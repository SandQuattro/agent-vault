//! The bridge between the approver engine and Telegram.
//!
//! Every input (engine events, Telegram updates and outbound send
//! confirmations) reaches the single coordinator thread through one
//! [`CoordinatorMsg`] channel. The coordinator never blocks on I/O: Bot API
//! calls go through the [`OutboundQueue`], drained by a dedicated worker
//! that owns every 429 sleep and network retry.
//!
//! A tap (`a:<ID>` / `d:<ID>`) is checked in this order, and anything
//! unexpected is dropped without a reply unless noted:
//!
//! 1. [`authorize_update`]: the allowed user, in their private chat.
//! 2. The effective mode is `approve` (config `approve` and a session that
//!    is not notify-only).
//! 3. The callback data parses.
//! 4. The card is open and the tapped `message_id` is one of its messages.
//! 5. `a:` on a truncated card → `⚠️ truncated — review locally`.
//! 6. The message text, entities and keyboard equal the [`SentCard`]
//!    recorded for that message; otherwise `⚠️ card was modified —
//!    re-sending`, a warning and a fresh card.
//! 7. A tap already in flight for the id → `⏳ already in progress`.
//! 8. Otherwise the command goes to the engine; the tap is answered once,
//!    by the `result` or the `resolved` event (whichever comes first), or
//!    `⏳ sent` after [`CALLBACK_ANSWER_DEADLINE`].
//!
//! Logs go to stderr and never contain the bot token, key material or
//! approval details (argv, cwd, …).

use std::collections::{HashMap, VecDeque};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use pentimento_agent_vault::approver::engine::{EngineCmd, EngineEvent, EngineHandle};
use pentimento_agent_vault::approver::ndjson::{ApproverInfo, EngineState, ResultCmd};
use pentimento_agent_vault::ipc::proto::{ApprovalOutcome, ApprovalView};
use pentimento_agent_vault::PvResult;

use crate::config::Mode;
use crate::render::{
    escape_html, final_status_line, keyboard, parse_callback_data, render_card, render_closed,
    RenderedCard, NO_LONGER_PENDING,
};
use crate::telegram::{
    CallbackQuery, InlineKeyboardMarkup, Message, MessageEntity, TelegramApi, TgError, Update,
};

/// Upper bound on queued non-callback outbound jobs (and, separately, on
/// queued callback answers).
pub const OUTBOUND_CAP: usize = 128;
/// The only entity kinds a sent card may come back with
/// (`expandable_blockquote` holds the collapsed details).
pub const ALLOWED_ENTITY_TYPES: [&str; 4] = ["bold", "code", "italic", "expandable_blockquote"];
/// Outbound network-error backoff; the job is dropped after the last one.
pub const OUTBOUND_RETRY_SECS: [u64; 4] = [1, 2, 5, 30];
/// Bounds applied to a `retry_after` before sleeping.
const RETRY_AFTER_MIN_SECS: u64 = 1;
const RETRY_AFTER_MAX_SECS: u64 = 60;
/// How long a tap may wait for the engine before it is answered `⏳ sent`.
pub const CALLBACK_ANSWER_DEADLINE: Duration = Duration::from_secs(10);
/// Startup drain and poller network-error backoff (the last value repeats).
pub const DRAIN_BACKOFF_SECS: [u64; 4] = [1, 2, 5, 30];
/// Long-poll timeout of `getUpdates`.
const POLL_TIMEOUT_SECS: u64 = 30;
/// Upper bound on one coordinator wait, so deadlines are checked often.
const COORDINATOR_TICK: Duration = Duration::from_secs(1);
/// `/start` reply.
const HELP_HTML: &str = "🔐 <b>pvault-tg</b> relays pvault approval requests to this chat.\n\
/status — engine state, vault TTL, pending count, approver and mode\n\
/pending — re-send a card for every pending approval";
/// How many approval ids answered `⏳ sent` are remembered for a late error.
const EXPIRED_CALLBACKS_CAP: usize = 128;
/// How many closed cards are remembered for late send confirmations.
pub const RECENTLY_RESOLVED_CAP: usize = 128;
/// How many recent warnings [`Coordinator::recent_warnings`] keeps.
const RECENT_WARNINGS_CAP: usize = 16;
/// Consecutive `429`s tolerated for one outbound job before it is dropped.
const MAX_RETRY_AFTER_ATTEMPTS: usize = 10;

/// What a card message looked like when Telegram accepted it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SentCard {
    pub expected_plain_text: String,
    pub expected_entities: Vec<MessageEntity>,
    pub expected_reply_markup: Option<InlineKeyboardMarkup>,
}

/// Outbound worker → coordinator: a card was sent as `message_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SentMessage {
    pub approval_id: String,
    pub message_id: i64,
    pub card: SentCard,
}

/// One open approval and every message showing it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardState {
    pub view: ApprovalView,
    pub truncated: bool,
    pub messages: HashMap<i64, SentCard>,
}

/// A tap forwarded to the engine and not yet answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingCallback {
    pub callback_query_id: String,
    pub approve: bool,
    pub deadline: Instant,
}

/// Everything the coordinator reacts to.
#[derive(Debug, Clone)]
pub enum CoordinatorMsg {
    Engine(EngineEvent),
    Update(Update),
    Sent(SentMessage),
}

/// One Bot API call for the outbound worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutboundJob {
    SendCard {
        approval_id: String,
        rendered: RenderedCard,
        reply_markup: Option<InlineKeyboardMarkup>,
    },
    SendText {
        html: String,
    },
    EditText {
        message_id: i64,
        html: String,
    },
    AnswerCallback {
        callback_query_id: String,
        text: String,
    },
}

impl OutboundJob {
    fn name(&self) -> &'static str {
        match self {
            OutboundJob::SendCard { .. } => "sendMessage (card)",
            OutboundJob::SendText { .. } => "sendMessage",
            OutboundJob::EditText { .. } => "editMessageText",
            OutboundJob::AnswerCallback { .. } => "answerCallbackQuery",
        }
    }
}

/// Blocks the calling worker thread (a seam so tests never really sleep).
pub type Sleeper = Arc<dyn Fn(Duration) + Send + Sync>;

/// A [`Sleeper`] backed by [`std::thread::sleep`].
#[must_use]
pub fn real_sleeper() -> Sleeper {
    Arc::new(std::thread::sleep)
}

pub(crate) fn warn(msg: &str) {
    eprintln!("pvault-tg: warning: {msg}");
}

fn clamp_retry_after(secs: u64) -> Duration {
    Duration::from_secs(secs.clamp(RETRY_AFTER_MIN_SECS, RETRY_AFTER_MAX_SECS))
}

#[derive(Default)]
struct Queues {
    priority: VecDeque<OutboundJob>,
    normal: VecDeque<OutboundJob>,
}

/// The outbound job queue: callback answers first, then everything else in
/// FIFO order. Clones share one queue.
#[derive(Clone, Default)]
pub struct OutboundQueue {
    inner: Arc<(Mutex<Queues>, Condvar)>,
}

impl std::fmt::Debug for OutboundQueue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutboundQueue")
            .field("len", &self.len())
            .finish()
    }
}

impl OutboundQueue {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, Queues> {
        // A panicking worker must not take the coordinator down with it.
        self.inner
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Queues `job`; `false` (and a warning) when its deque is full.
    pub fn push(&self, job: OutboundJob) -> bool {
        let mut q = self.lock();
        let deque = if matches!(job, OutboundJob::AnswerCallback { .. }) {
            &mut q.priority
        } else {
            &mut q.normal
        };
        if deque.len() >= OUTBOUND_CAP {
            drop(q);
            warn(&format!("outbound queue full; dropping {}", job.name()));
            return false;
        }
        deque.push_back(job);
        drop(q);
        self.inner.1.notify_one();
        true
    }

    /// Jobs waiting in both deques.
    #[must_use]
    pub fn len(&self) -> usize {
        let q = self.lock();
        q.priority.len() + q.normal.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn pop(&self, wait: Duration) -> Option<OutboundJob> {
        let deadline = Instant::now() + wait;
        let mut q = self.lock();
        loop {
            if let Some(job) = q.priority.pop_front().or_else(|| q.normal.pop_front()) {
                return Some(job);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return None;
            }
            q = self
                .inner
                .1
                .wait_timeout(q, left)
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0;
        }
    }

    /// Waits up to `wait` for a job and runs it against `api` (with
    /// retries); `false` when no job arrived.
    pub fn process_next(
        &self,
        api: &dyn TelegramApi,
        chat_id: i64,
        coord_tx: &Sender<CoordinatorMsg>,
        sleep: &Sleeper,
        wait: Duration,
    ) -> bool {
        let Some(job) = self.pop(wait) else {
            return false;
        };
        let name = job.name();
        match job {
            OutboundJob::SendCard {
                approval_id,
                rendered,
                reply_markup,
            } => {
                let Some(message) = with_retry(name, sleep, || {
                    api.send_message(chat_id, &rendered.html, reply_markup.as_ref())
                }) else {
                    return true;
                };
                if let Some(sent) = verify_sent_card(approval_id, rendered, reply_markup, message) {
                    // The coordinator is gone only during shutdown.
                    let _ = coord_tx.send(CoordinatorMsg::Sent(sent));
                }
            }
            OutboundJob::SendText { html } => {
                with_retry(name, sleep, || api.send_message(chat_id, &html, None));
            }
            OutboundJob::EditText { message_id, html } => {
                with_retry(name, sleep, || {
                    api.edit_message_text(chat_id, message_id, &html)
                });
            }
            OutboundJob::AnswerCallback {
                callback_query_id,
                text,
            } => {
                with_retry(name, sleep, || {
                    api.answer_callback_query(&callback_query_id, &text)
                });
            }
        }
        true
    }
}

/// Runs `call` until it succeeds: `429` sleeps `retry_after` (clamped to
/// `1..=60` s), network errors back off per [`OUTBOUND_RETRY_SECS`], and
/// anything else (or exhausted retries) drops the job with a warning.
fn with_retry<T>(
    name: &str,
    sleep: &Sleeper,
    mut call: impl FnMut() -> Result<T, TgError>,
) -> Option<T> {
    let mut network_failures = 0;
    let mut rate_limits = 0;
    loop {
        match call() {
            Ok(v) => return Some(v),
            Err(TgError::RetryAfter(s)) if rate_limits < MAX_RETRY_AFTER_ATTEMPTS => {
                rate_limits += 1;
                sleep(clamp_retry_after(s));
            }
            Err(TgError::Network(_)) if network_failures < OUTBOUND_RETRY_SECS.len() => {
                sleep(Duration::from_secs(OUTBOUND_RETRY_SECS[network_failures]));
                network_failures += 1;
            }
            Err(e) => {
                warn(&format!("{name} failed; dropping it: {e}"));
                return None;
            }
        }
    }
}

/// Checks Telegram's echo of a sent card against what was rendered; the
/// [`SentMessage`] to record, or `None` (with a warning) on any mismatch.
fn verify_sent_card(
    approval_id: String,
    rendered: RenderedCard,
    reply_markup: Option<InlineKeyboardMarkup>,
    message: Message,
) -> Option<SentMessage> {
    let entities = message.entities.unwrap_or_default();
    let problem = if message.text.as_deref() != Some(rendered.plain_text.as_str()) {
        Some("text")
    } else if message.reply_markup != reply_markup {
        Some("reply markup")
    } else if entities
        .iter()
        .any(|e| !ALLOWED_ENTITY_TYPES.contains(&e.kind.as_str()))
    {
        Some("entity types")
    } else {
        None
    };
    if let Some(what) = problem {
        warn(&format!(
            "Telegram reported a different {what} for card {approval_id} (message {}); \
             it will not accept taps",
            message.message_id
        ));
        return None;
    }
    Some(SentMessage {
        approval_id,
        message_id: message.message_id,
        card: SentCard {
            expected_plain_text: rendered.plain_text,
            expected_entities: entities,
            expected_reply_markup: reply_markup,
        },
    })
}

/// `true` only for the allowed user in their private chat, for a message
/// (with a sender) or a callback (with its message).
#[must_use]
pub fn authorize_update(update: &Update, allowed_user_id: i64) -> bool {
    let chat_ok = |m: &Message| m.chat.id == allowed_user_id && m.chat.kind == "private";
    let message_ok = update
        .message
        .as_ref()
        .map(|m| m.from.as_ref().is_some_and(|u| u.id == allowed_user_id) && chat_ok(m));
    let callback_ok = update
        .callback_query
        .as_ref()
        .map(|cb| cb.from.id == allowed_user_id && cb.message.as_ref().is_some_and(chat_ok));
    match (message_ok, callback_ok) {
        (None, None) => false,
        (m, c) => m.unwrap_or(true) && c.unwrap_or(true),
    }
}

// ---------------------------------------------------------------------------
// Coordinator.
// ---------------------------------------------------------------------------

/// Where the coordinator sends approve / deny commands (the engine, or a
/// recording sink in tests).
pub trait EngineSink: Send {
    fn send(&self, cmd: EngineCmd) -> PvResult<()>;
}

impl EngineSink for EngineHandle {
    fn send(&self, cmd: EngineCmd) -> PvResult<()> {
        EngineHandle::send(self, cmd)
    }
}

/// The parts of the config the coordinator needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BridgeSettings {
    pub allowed_user_id: i64,
    pub mode: Mode,
    pub notify_lock_events: bool,
}

/// Owns every card, pending tap and engine fact; runs on one thread and
/// never blocks (all Bot API calls go through the [`OutboundQueue`]).
pub struct Coordinator<E: EngineSink> {
    settings: BridgeSettings,
    engine: E,
    outbound: OutboundQueue,
    /// Open approvals by id.
    pub cards: HashMap<String, CardState>,
    /// Recently closed approvals: `(id, closed card HTML)` (the card plus
    /// its final status line), oldest first, at most
    /// [`RECENTLY_RESOLVED_CAP`].
    pub recently_resolved: VecDeque<(String, String)>,
    /// Taps forwarded to the engine and not yet answered, by approval id.
    pub pending_callbacks: HashMap<String, PendingCallback>,
    /// Approval ids whose tap was answered `⏳ sent` before any result.
    expired_callbacks: VecDeque<String>,
    /// The last engine state, for `/status`.
    engine_state: String,
    /// `Some(true)` after `locked`, `Some(false)` after `ready`.
    vault_locked: Option<bool>,
    /// The session from the last `ready`.
    session: Option<ApproverInfo>,
    ttl_remaining_secs: Option<u64>,
    warned_notify_only: bool,
    warnings: VecDeque<String>,
}

impl<E: EngineSink> std::fmt::Debug for Coordinator<E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Coordinator")
            .field("settings", &self.settings)
            .field("engine_state", &self.engine_state)
            .field("cards", &self.cards.len())
            .field("pending_callbacks", &self.pending_callbacks.len())
            .finish_non_exhaustive()
    }
}

impl<E: EngineSink> Coordinator<E> {
    #[must_use]
    pub fn new(settings: BridgeSettings, engine: E, outbound: OutboundQueue) -> Self {
        Self {
            settings,
            engine,
            outbound,
            cards: HashMap::new(),
            recently_resolved: VecDeque::new(),
            pending_callbacks: HashMap::new(),
            expired_callbacks: VecDeque::new(),
            engine_state: "starting".to_owned(),
            vault_locked: None,
            session: None,
            ttl_remaining_secs: None,
            warned_notify_only: false,
            warnings: VecDeque::new(),
        }
    }

    /// The most recent warnings logged by the coordinator (oldest first).
    #[must_use]
    pub fn recent_warnings(&self) -> Vec<String> {
        self.warnings.iter().cloned().collect()
    }

    fn warn(&mut self, msg: String) {
        warn(&msg);
        if self.warnings.len() >= RECENT_WARNINGS_CAP {
            self.warnings.pop_front();
        }
        self.warnings.push_back(msg);
    }

    /// Cards carry buttons and taps are honoured only when the config says
    /// `approve` and the daemon session is not notify-only.
    fn approve_mode(&self) -> bool {
        self.settings.mode == Mode::Approve && self.session.as_ref().is_some_and(|s| !s.notify_only)
    }

    fn push(&self, job: OutboundJob) {
        // A full queue has already logged the drop.
        let _ = self.outbound.push(job);
    }

    /// Reacts to one input.
    pub fn handle(&mut self, msg: CoordinatorMsg, now: Instant, now_unix: u64) {
        match msg {
            CoordinatorMsg::Engine(ev) => self.on_engine(ev, now_unix),
            CoordinatorMsg::Update(u) => self.on_update(&u, now, now_unix),
            CoordinatorMsg::Sent(sent) => self.on_sent(sent),
        }
    }

    /// Time-driven work: answers `⏳ sent` to every tap past its deadline.
    pub fn tick(&mut self, now: Instant) {
        let mut expired: Vec<String> = self
            .pending_callbacks
            .iter()
            .filter(|(_, p)| p.deadline <= now)
            .map(|(id, _)| id.clone())
            .collect();
        expired.sort();
        for id in expired {
            if let Some(p) = self.pending_callbacks.remove(&id) {
                self.answer(p.callback_query_id, "⏳ sent");
                if self.expired_callbacks.len() >= EXPIRED_CALLBACKS_CAP {
                    self.expired_callbacks.pop_front();
                }
                self.expired_callbacks.push_back(id);
            }
        }
    }

    fn answer(&self, callback_query_id: String, text: &str) {
        self.push(OutboundJob::AnswerCallback {
            callback_query_id,
            text: text.to_owned(),
        });
    }

    fn on_engine(&mut self, ev: EngineEvent, now_unix: u64) {
        match ev {
            EngineEvent::State(state) => self.on_state(state),
            EngineEvent::Status {
                ttl_remaining_secs, ..
            } => self.ttl_remaining_secs = ttl_remaining_secs,
            EngineEvent::Snapshot { items } => {
                let live: std::collections::HashSet<&str> =
                    items.iter().map(|v| v.id.as_str()).collect();
                let mut vanished: Vec<String> = self
                    .cards
                    .keys()
                    .filter(|id| !live.contains(id.as_str()))
                    .cloned()
                    .collect();
                vanished.sort();
                for id in vanished {
                    self.close_card(&id, NO_LONGER_PENDING, now_unix);
                }
                for view in items {
                    if !self.cards.contains_key(&view.id) {
                        self.open_card(view, now_unix);
                    }
                }
            }
            EngineEvent::Requested { approval } => {
                if !self.cards.contains_key(&approval.id) {
                    self.open_card(approval, now_unix);
                }
            }
            EngineEvent::Resolved {
                id,
                outcome,
                resolved_by,
            } => {
                if let Some(p) = self.pending_callbacks.remove(&id) {
                    let text = match outcome {
                        ApprovalOutcome::Approved => "✅ approved",
                        ApprovalOutcome::Denied => "❌ denied",
                        ApprovalOutcome::Timeout => "⏱ timed out",
                        ApprovalOutcome::Cancelled => "🚫 cancelled",
                    };
                    self.answer(p.callback_query_id, text);
                }
                // The card shows the outcome; a trailing result adds nothing.
                self.expired_callbacks.retain(|e| *e != id);
                let status = final_status_line(outcome, resolved_by.as_deref());
                self.close_card(&id, &status, now_unix);
            }
            EngineEvent::Result {
                cmd, id, ok, code, ..
            } => self.on_result(cmd, &id, ok, code.as_deref()),
            EngineEvent::Error { message } => self.warn(format!("engine error: {message}")),
        }
    }

    fn on_state(&mut self, state: EngineState) {
        match state {
            EngineState::Ready {
                approver,
                ttl_remaining_secs,
            } => {
                if self.settings.mode == Mode::Approve
                    && approver.notify_only
                    && !self.warned_notify_only
                {
                    self.warned_notify_only = true;
                    self.warn(format!(
                        "config mode is approve, but approver {} is notify-only on the daemon; \
                         acting as notify-only",
                        approver.name
                    ));
                }
                if self.settings.notify_lock_events && self.vault_locked == Some(true) {
                    self.push(OutboundJob::SendText {
                        html: "🔓 vault unlocked".to_owned(),
                    });
                }
                self.engine_state = "ready".to_owned();
                self.session = Some(approver);
                self.ttl_remaining_secs = ttl_remaining_secs;
                self.vault_locked = Some(false);
            }
            EngineState::Locked => {
                if self.settings.notify_lock_events && self.vault_locked != Some(true) {
                    self.push(OutboundJob::SendText {
                        html: "🔒 vault locked".to_owned(),
                    });
                }
                self.engine_state = "locked".to_owned();
                self.ttl_remaining_secs = None;
                self.vault_locked = Some(true);
            }
            EngineState::Connecting => self.engine_state = "connecting".to_owned(),
            EngineState::Disconnected {
                reason,
                retry_in_secs,
            } => {
                self.engine_state = format!("disconnected ({reason}; retry in {retry_in_secs} s)");
            }
            EngineState::AuthFailed {
                reason,
                retry_in_secs,
            } => {
                self.engine_state = format!("auth_failed ({reason}; retry in {retry_in_secs} s)");
            }
        }
    }

    /// Answers the tap waiting for `id`, or posts a failure whose tap was
    /// already answered `⏳ sent`; otherwise (a result after `resolved`)
    /// does nothing.
    fn on_result(&mut self, cmd: ResultCmd, id: &str, ok: bool, code: Option<&str>) {
        let code = code.unwrap_or("internal");
        if let Some(p) = self.pending_callbacks.remove(id) {
            let text = match (ok, cmd, code) {
                (true, ResultCmd::Approve, _) => "✅ approved".to_owned(),
                (true, ResultCmd::Deny, _) => "❌ denied".to_owned(),
                (false, _, "approval_not_found") => "⚠️ not pending".to_owned(),
                (false, _, code) => format!("⚠️ {code}"),
            };
            self.answer(p.callback_query_id, &text);
        } else if let Some(pos) = self.expired_callbacks.iter().position(|e| e == id) {
            self.expired_callbacks.remove(pos);
            if !ok {
                self.push(OutboundJob::SendText {
                    html: escape_html(&format!("⚠️ {id}: {code}")),
                });
            }
        }
    }

    fn on_update(&mut self, update: &Update, now: Instant, now_unix: u64) {
        if !authorize_update(update, self.settings.allowed_user_id) {
            return;
        }
        if let Some(cb) = &update.callback_query {
            self.on_callback(cb, now, now_unix);
        } else if let Some(text) = update.message.as_ref().and_then(|m| m.text.as_deref()) {
            self.on_command(text, now_unix);
        }
    }

    /// `/status`, `/pending` and `/start` (an `@botname` suffix is
    /// allowed); anything else is ignored.
    fn on_command(&mut self, text: &str, now_unix: u64) {
        let word = text.split_whitespace().next().unwrap_or_default();
        let cmd = word.split_once('@').map_or(word, |(c, _)| c);
        match cmd {
            "/status" => {
                let html = self.status_html();
                self.push(OutboundJob::SendText { html });
            }
            "/pending" => {
                let mut ids: Vec<(u64, String)> = self
                    .cards
                    .values()
                    .map(|c| (c.view.created_unix, c.view.id.clone()))
                    .collect();
                ids.sort();
                if ids.is_empty() {
                    self.push(OutboundJob::SendText {
                        html: "no pending approvals".to_owned(),
                    });
                }
                for (_, id) in ids {
                    self.send_card(&id, now_unix);
                }
            }
            "/start" => self.push(OutboundJob::SendText {
                html: HELP_HTML.to_owned(),
            }),
            _ => {}
        }
    }

    fn status_html(&self) -> String {
        let code = |s: &str| format!("<code>{}</code>", escape_html(s));
        let ttl = self
            .ttl_remaining_secs
            .map_or_else(|| "unknown".to_owned(), |t| format!("{t} s"));
        let approver = self.session.as_ref().map_or("none", |s| s.name.as_str());
        let mode = if self.approve_mode() {
            "approve"
        } else if self.settings.mode == Mode::Approve
            && self.session.as_ref().is_some_and(|s| s.notify_only)
        {
            "notify-only (daemon policy)"
        } else {
            "notify-only"
        };
        format!(
            "<b>pvault-tg status</b>\nengine: {}\nvault TTL: {}\npending: {}\napprover: {}\nmode: {}",
            code(&self.engine_state),
            code(&ttl),
            code(&self.cards.len().to_string()),
            code(approver),
            code(mode),
        )
    }

    /// Validates a tap and forwards it to the engine; see the module docs
    /// for the order of checks.
    fn on_callback(&mut self, cb: &CallbackQuery, now: Instant, now_unix: u64) {
        if !self.approve_mode() {
            return;
        }
        let Some((approve, id)) = cb.data.as_deref().and_then(parse_callback_data) else {
            return;
        };
        let Some(message) = &cb.message else {
            return;
        };
        let Some(card) = self.cards.get(&id) else {
            return;
        };
        let Some(sent) = card.messages.get(&message.message_id) else {
            return;
        };
        if approve && card.truncated {
            self.answer(cb.id.clone(), "⚠️ truncated — review locally");
            return;
        }
        let intact = message.text.as_deref() == Some(sent.expected_plain_text.as_str())
            && message.entities.as_deref().unwrap_or_default() == sent.expected_entities.as_slice()
            && message.reply_markup == sent.expected_reply_markup;
        if !intact {
            self.warn(format!(
                "card {id} (message {}) was modified on Telegram; refusing the tap and re-sending",
                message.message_id
            ));
            self.answer(cb.id.clone(), "⚠️ card was modified — re-sending");
            self.send_card(&id, now_unix);
            return;
        }
        if self.pending_callbacks.contains_key(&id) {
            self.answer(cb.id.clone(), "⏳ already in progress");
            return;
        }
        let cmd = if approve {
            EngineCmd::Approve(id.clone())
        } else {
            EngineCmd::Deny(id.clone())
        };
        if let Err(e) = self.engine.send(cmd) {
            self.warn(format!("cannot reach the approver engine: {}", e.message));
            self.answer(cb.id.clone(), &format!("⚠️ {}", e.code.as_str()));
            return;
        }
        self.pending_callbacks.insert(
            id,
            PendingCallback {
                callback_query_id: cb.id.clone(),
                approve,
                deadline: now + CALLBACK_ANSWER_DEADLINE,
            },
        );
    }

    fn on_sent(&mut self, sent: SentMessage) {
        if let Some(card) = self.cards.get_mut(&sent.approval_id) {
            card.messages.insert(sent.message_id, sent.card);
        } else if let Some((_, html)) = self
            .recently_resolved
            .iter()
            .rev()
            .find(|(id, _)| *id == sent.approval_id)
        {
            let html = html.clone();
            self.push(OutboundJob::EditText {
                message_id: sent.message_id,
                html,
            });
        }
    }

    /// Records a new card and queues its first message.
    fn open_card(&mut self, view: ApprovalView, now_unix: u64) {
        let id = view.id.clone();
        self.cards.insert(
            id.clone(),
            CardState {
                view,
                truncated: false,
                messages: HashMap::new(),
            },
        );
        self.send_card(&id, now_unix);
    }

    /// Queues one more message for the open card `id`, freshly rendered.
    fn send_card(&mut self, id: &str, now_unix: u64) {
        let approve_mode = self.approve_mode();
        let Some(card) = self.cards.get_mut(id) else {
            return;
        };
        let rendered = render_card(&card.view, now_unix);
        // Once truncated, always truncated (the countdown can change the length).
        card.truncated |= rendered.truncated;
        let reply_markup = keyboard(id, approve_mode, card.truncated);
        self.push(OutboundJob::SendCard {
            approval_id: id.to_owned(),
            rendered,
            reply_markup,
        });
    }

    /// Edits every message of `id` to its final state and forgets the card.
    fn close_card(&mut self, id: &str, status_line: &str, now_unix: u64) {
        let Some(card) = self.cards.remove(id) else {
            return;
        };
        let html = render_closed(&card.view, status_line, now_unix);
        let mut ids: Vec<i64> = card.messages.into_keys().collect();
        ids.sort_unstable();
        for message_id in ids {
            self.push(OutboundJob::EditText {
                message_id,
                html: html.clone(),
            });
        }
        if self.recently_resolved.len() >= RECENTLY_RESOLVED_CAP {
            self.recently_resolved.pop_front();
        }
        self.recently_resolved.push_back((id.to_owned(), html));
    }
}

// ---------------------------------------------------------------------------
// Threads.
// ---------------------------------------------------------------------------

fn backoff(table: &[u64], failures: usize) -> Duration {
    Duration::from_secs(table[failures.min(table.len() - 1)])
}

/// Confirms every update queued while the bridge was down without applying
/// any: retries `getUpdates(offset = -1, timeout = 0)` until it succeeds and
/// returns the offset to poll from (`None` when nothing was queued).
pub fn drain_stale_updates(api: &dyn TelegramApi, sleep: &Sleeper) -> Option<i64> {
    let mut failures = 0;
    loop {
        match api.get_updates(Some(-1), 0) {
            Ok(updates) => return updates.last().map(|u| u.update_id + 1),
            Err(TgError::RetryAfter(s)) => sleep(clamp_retry_after(s)),
            Err(e) => {
                warn(&format!("draining stale updates failed: {e}"));
                sleep(backoff(&DRAIN_BACKOFF_SECS, failures));
                failures += 1;
            }
        }
    }
}

/// Starts the long-poll thread: forwards every update to the coordinator
/// and advances the offset past it. It stops once the coordinator is gone.
pub fn spawn_poller(
    api: Arc<dyn TelegramApi>,
    offset: Option<i64>,
    coord_tx: Sender<CoordinatorMsg>,
    sleep: Sleeper,
) -> JoinHandle<()> {
    std::thread::Builder::new()
        .name("pvault-tg-poll".to_owned())
        .spawn(move || {
            let mut offset = offset;
            let mut failures = 0;
            loop {
                match api.get_updates(offset, POLL_TIMEOUT_SECS) {
                    Ok(updates) => {
                        failures = 0;
                        for u in updates {
                            offset = Some(u.update_id + 1);
                            if coord_tx.send(CoordinatorMsg::Update(u)).is_err() {
                                return;
                            }
                        }
                    }
                    Err(TgError::RetryAfter(s)) => sleep(clamp_retry_after(s)),
                    Err(e) => {
                        warn(&format!("getUpdates failed: {e}"));
                        sleep(backoff(&DRAIN_BACKOFF_SECS, failures));
                        failures += 1;
                    }
                }
            }
        })
        .expect("cannot spawn the Telegram poll thread")
}

/// Starts the outbound worker thread: runs queued jobs against `api` for
/// `chat_id` for the life of the process.
pub fn spawn_outbound_worker(
    queue: OutboundQueue,
    api: Arc<dyn TelegramApi>,
    chat_id: i64,
    coord_tx: Sender<CoordinatorMsg>,
    sleep: Sleeper,
) -> JoinHandle<()> {
    std::thread::Builder::new()
        .name("pvault-tg-send".to_owned())
        .spawn(move || loop {
            queue.process_next(&*api, chat_id, &coord_tx, &sleep, COORDINATOR_TICK);
        })
        .expect("cannot spawn the Telegram outbound thread")
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The coordinator loop: one `recv_timeout` (at most 1 s) per iteration,
/// then [`Coordinator::tick`]. Returns once every sender is gone.
pub fn run_coordinator<E: EngineSink>(mut coord: Coordinator<E>, rx: Receiver<CoordinatorMsg>) {
    loop {
        match rx.recv_timeout(COORDINATOR_TICK) {
            Ok(msg) => coord.handle(msg, Instant::now(), unix_now()),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        coord.tick(Instant::now());
    }
}
