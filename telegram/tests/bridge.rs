//! Integration tests for `pvault-tg`.

use std::collections::VecDeque;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Mutex;

use pvault_tg::telegram::*;

/// One recorded Bot API call.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Call {
    GetMe,
    GetUpdates {
        offset: Option<i64>,
        timeout_secs: u64,
    },
    SendMessage {
        chat_id: i64,
        html: String,
        reply_markup: Option<InlineKeyboardMarkup>,
    },
    EditMessageText {
        chat_id: i64,
        message_id: i64,
        html: String,
    },
    AnswerCallbackQuery {
        callback_query_id: String,
        text: String,
    },
}

/// Parses Telegram HTML (`b`, `i`, `code`, `<blockquote expandable>` and the
/// four escapes) into text plus entities with UTF-16 offsets, the way the Bot
/// API reports a sent message.
fn parse_tg_html(html: &str) -> (String, Vec<MessageEntity>) {
    let mut text = String::new();
    let mut units: i64 = 0;
    let mut open: Vec<(&str, i64)> = Vec::new();
    let mut entities = Vec::new();
    let mut rest = html;
    while let Some(c) = rest.chars().next() {
        if c == '<' {
            let end = rest.find('>').expect("unterminated tag");
            let tag = &rest[1..end];
            if let Some(name) = tag.strip_prefix('/') {
                let (open_tag, start) = open.pop().expect("unbalanced close tag");
                assert_eq!(open_tag.split(' ').next(), Some(name), "mismatched tag");
                let kind = match open_tag {
                    "b" => "bold",
                    "i" => "italic",
                    "code" => "code",
                    "blockquote expandable" => "expandable_blockquote",
                    other => panic!("unsupported tag {other}"),
                };
                if units > start {
                    entities.push(MessageEntity {
                        kind: kind.to_owned(),
                        offset: start,
                        length: units - start,
                        extra: Default::default(),
                    });
                }
            } else {
                open.push((tag, units));
            }
            rest = &rest[end + 1..];
            continue;
        }
        let (ch, len) = if c == '&' {
            let end = rest.find(';').expect("unterminated entity");
            let ch = match &rest[..=end] {
                "&amp;" => '&',
                "&lt;" => '<',
                "&gt;" => '>',
                "&quot;" => '"',
                other => panic!("unsupported entity {other}"),
            };
            (ch, end + 1)
        } else {
            (c, c.len_utf8())
        };
        text.push(ch);
        units += i64::try_from(ch.len_utf16()).unwrap();
        rest = &rest[len..];
    }
    assert!(open.is_empty(), "unclosed tag");
    entities.sort_by_key(|e| e.offset);
    (text, entities)
}

/// A scripted, recording [`TelegramApi`]. `sendMessage` answers like
/// Telegram (parsed text, entities, echoed keyboard) unless a scripted
/// result is queued.
#[derive(Default)]
struct MockTelegram {
    calls: Mutex<Vec<Call>>,
    updates: Mutex<VecDeque<Result<Vec<Update>, TgError>>>,
    /// What `getUpdates` returns once `updates` is empty (default `Ok([])`).
    updates_exhausted: Mutex<Option<TgError>>,
    send_results: Mutex<VecDeque<Result<Message, TgError>>>,
    next_message_id: AtomicI64,
}

#[allow(dead_code)] // Helpers used by later bridge tests.
impl MockTelegram {
    fn new() -> Self {
        Self {
            next_message_id: AtomicI64::new(100),
            ..Self::default()
        }
    }

    fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }

    fn push_updates(&self, r: Result<Vec<Update>, TgError>) {
        self.updates.lock().unwrap().push_back(r);
    }

    fn push_send_result(&self, r: Result<Message, TgError>) {
        self.send_results.lock().unwrap().push_back(r);
    }

    fn record(&self, call: Call) {
        self.calls.lock().unwrap().push(call);
    }
}

impl TelegramApi for MockTelegram {
    fn get_me(&self) -> Result<User, TgError> {
        self.record(Call::GetMe);
        Ok(User {
            id: 1,
            is_bot: true,
            username: Some("pvault_test_bot".to_owned()),
        })
    }

    fn get_updates(&self, offset: Option<i64>, timeout_secs: u64) -> Result<Vec<Update>, TgError> {
        self.record(Call::GetUpdates {
            offset,
            timeout_secs,
        });
        let next = self.updates.lock().unwrap().pop_front();
        next.unwrap_or_else(|| match self.updates_exhausted.lock().unwrap().clone() {
            Some(e) => Err(e),
            None => Ok(Vec::new()),
        })
    }

    fn send_message(
        &self,
        chat_id: i64,
        html: &str,
        reply_markup: Option<&InlineKeyboardMarkup>,
    ) -> Result<Message, TgError> {
        self.record(Call::SendMessage {
            chat_id,
            html: html.to_owned(),
            reply_markup: reply_markup.cloned(),
        });
        if let Some(r) = self.send_results.lock().unwrap().pop_front() {
            return r;
        }
        let (text, entities) = parse_tg_html(html);
        Ok(Message {
            message_id: self.next_message_id.fetch_add(1, Ordering::SeqCst),
            chat: Chat {
                id: chat_id,
                kind: "private".to_owned(),
            },
            from: Some(User {
                id: 1,
                is_bot: true,
                username: Some("pvault_test_bot".to_owned()),
            }),
            text: Some(text),
            entities: (!entities.is_empty()).then_some(entities),
            reply_markup: reply_markup.cloned(),
        })
    }

    fn edit_message_text(&self, chat_id: i64, message_id: i64, html: &str) -> Result<(), TgError> {
        self.record(Call::EditMessageText {
            chat_id,
            message_id,
            html: html.to_owned(),
        });
        Ok(())
    }

    fn answer_callback_query(&self, callback_query_id: &str, text: &str) -> Result<(), TgError> {
        self.record(Call::AnswerCallbackQuery {
            callback_query_id: callback_query_id.to_owned(),
            text: text.to_owned(),
        });
        Ok(())
    }
}

fn mode_of(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn init_writes_seed_ppk_config_and_refuses_overwrite() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("pvault-tg");
    let config = dir.join("config.toml");
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_pvault-tg"))
            .args(["init", "--user-id", "42", "--config"])
            .arg(&config)
            .env_remove("PVAULT_TG_BOT_TOKEN")
            .output()
            .unwrap()
    };
    let out = run();
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(out.status.success(), "stdout: {stdout}\nstderr: {stderr}");

    let seed = dir.join("telegram.seed");
    let ppk = dir.join("telegram.ppk");
    assert_eq!(mode_of(&dir), 0o700);
    assert_eq!(mode_of(&seed), 0o600);
    assert_eq!(mode_of(&config), 0o600);
    assert_eq!(mode_of(&ppk) & 0o600, 0o600);

    // The .ppk is the public half of the .seed.
    let sk = pentimento_core::decode_signing_seed_armored(&std::fs::read_to_string(&seed).unwrap())
        .unwrap();
    let vk =
        pentimento_core::decode_signing_public_key_armored(&std::fs::read_to_string(&ppk).unwrap())
            .unwrap();
    assert_eq!(sk.public_key(), vk);
    let fp = pentimento_core::format_fingerprint(&vk.fingerprint());
    assert!(stdout.contains(&format!("fingerprint: {fp}")), "{stdout}");
    assert!(
        stdout.contains(&format!(
            "pvault approver add telegram --pubkey {} --notify-only",
            ppk.display()
        )),
        "{stdout}"
    );
    assert!(stdout.contains("chmod 600"), "{stdout}");

    // The config is complete once the bot token file exists.
    let token = dir.join("bot.token");
    std::fs::write(&token, "123:abc\n").unwrap();
    std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).unwrap();
    let cfg = pvault_tg::config::load_config(&config).unwrap();
    assert_eq!(cfg.allowed_user_id, 42);
    assert_eq!(cfg.approver_name, "telegram");
    assert_eq!(cfg.key_file, seed);
    assert_eq!(cfg.bot_token_file.as_deref(), Some(token.as_path()));
    assert_eq!(cfg.mode, pvault_tg::config::Mode::NotifyOnly);

    // A second run refuses to overwrite anything.
    let before = std::fs::read(&seed).unwrap();
    let out = run();
    assert!(!out.status.success());
    assert_eq!(std::fs::read(&seed).unwrap(), before);
}

fn sample_view() -> pentimento_agent_vault::ipc::proto::ApprovalView {
    use pentimento_agent_vault::ipc::proto::{
        ApprovalView, ConfigDigestView, EnvSecretRef, PeerView,
    };
    ApprovalView {
        id: "K7Q2M9XD".into(),
        tool: "gh".into(),
        exec: "/usr/bin/gh".into(),
        argv: vec!["pr".into(), "".into(), "<&\">".into()],
        env_secrets: vec![EnvSecretRef {
            var: "API".into(),
            secret: "api.dev".into(),
        }],
        cwd: "/w".into(),
        workspace: "/w".into(),
        socket: "host".into(),
        peer: PeerView {
            pid: Some(7),
            uid: 1000,
            exe: Some("/usr/bin/node 😀".into()),
        },
        matched_rule: "approve_prefixes: pr".into(),
        config_digests: vec![ConfigDigestView {
            path: "/w/.env".into(),
            digest: None,
            changed_since_last_approval: true,
        }],
        created_unix: 1_000,
        deadline_unix: 1_180,
    }
}

#[test]
fn mock_telegram_reports_rendered_cards_like_telegram() {
    use pvault_tg::render::{keyboard, render_card};

    let mock = MockTelegram::new();
    let api: &dyn TelegramApi = &mock;
    let card = render_card(&sample_view(), 1_000);
    let kb = keyboard("K7Q2M9XD", true, card.truncated);
    let msg = api.send_message(42, &card.html, kb.as_ref()).unwrap();
    // What Telegram reports back is exactly the rendered plain text, with
    // only the allowed entity kinds.
    assert_eq!(msg.text.as_deref(), Some(card.plain_text.as_str()));
    assert_eq!(msg.reply_markup, kb);
    let entities = msg.entities.unwrap();
    assert!(entities
        .iter()
        .all(|e| ALLOWED_ENTITY_TYPES.contains(&e.kind.as_str())));
    assert!(
        entities.iter().any(|e| e.kind == "expandable_blockquote"),
        "collapsed details"
    );
    let total = i64::try_from(card.plain_text.encode_utf16().count()).unwrap();
    assert!(entities.iter().all(|e| e.offset + e.length <= total));

    api.edit_message_text(42, msg.message_id, "done").unwrap();
    api.answer_callback_query("cbq", "✅ approved").unwrap();
    mock.push_updates(Err(TgError::Network("down".into())));
    assert!(api.get_updates(Some(-1), 0).is_err());
    assert_eq!(api.get_updates(None, 30).unwrap(), Vec::new());
    let calls = mock.calls();
    assert_eq!(calls.len(), 5);
    assert!(matches!(&calls[0], Call::SendMessage { chat_id: 42, .. }));
    assert_eq!(
        calls[1],
        Call::EditMessageText {
            chat_id: 42,
            message_id: msg.message_id,
            html: "done".into()
        }
    );
    assert_eq!(
        calls[3],
        Call::GetUpdates {
            offset: Some(-1),
            timeout_secs: 0
        }
    );
}

// ---------------------------------------------------------------------------
// Bridge (T2.4+): shared helpers.
// ---------------------------------------------------------------------------

use std::sync::mpsc;
use std::sync::Arc;
use std::time::Duration;

use pvault_tg::bridge::*;

const USER: i64 = 42;

/// A sleeper that records every requested duration and never sleeps.
fn recording_sleeper() -> (Sleeper, Arc<Mutex<Vec<Duration>>>) {
    let slept = Arc::new(Mutex::new(Vec::new()));
    let rec = Arc::clone(&slept);
    let sleeper: Sleeper = Arc::new(move |d| rec.lock().unwrap().push(d));
    (sleeper, slept)
}

fn secs(v: &[u64]) -> Vec<Duration> {
    v.iter().map(|s| Duration::from_secs(*s)).collect()
}

fn private_chat(id: i64) -> Chat {
    Chat {
        id,
        kind: "private".to_owned(),
    }
}

fn user(id: i64) -> User {
    User {
        id,
        is_bot: false,
        username: None,
    }
}

fn text_update(update_id: i64, from: i64, chat: Chat, text: &str) -> Update {
    Update {
        update_id,
        message: Some(Message {
            message_id: 5000 + update_id,
            chat,
            from: Some(user(from)),
            text: Some(text.to_owned()),
            entities: None,
            reply_markup: None,
        }),
        callback_query: None,
    }
}

fn callback_update(update_id: i64, from: i64, message: Message, data: &str) -> Update {
    Update {
        update_id,
        message: None,
        callback_query: Some(CallbackQuery {
            id: format!("cbq-{update_id}"),
            from: user(from),
            message: Some(message),
            data: Some(data.to_owned()),
        }),
    }
}

/// Drains `queue` through `mock`, returning every coordinator message the
/// worker produced.
fn drain_queue(queue: &OutboundQueue, mock: &MockTelegram) -> Vec<CoordinatorMsg> {
    let (tx, rx) = mpsc::channel();
    let (sleeper, _) = recording_sleeper();
    while queue.process_next(mock, USER, &tx, &sleeper, Duration::ZERO) {}
    drop(tx);
    rx.into_iter().collect()
}

fn sent_of(msgs: Vec<CoordinatorMsg>) -> Vec<SentMessage> {
    msgs.into_iter()
        .map(|m| match m {
            CoordinatorMsg::Sent(s) => s,
            other => panic!("unexpected {other:?}"),
        })
        .collect()
}

fn send_card_job(view: &pentimento_agent_vault::ipc::proto::ApprovalView, now: u64) -> OutboundJob {
    let rendered = pvault_tg::render::render_card(view, now);
    let reply_markup = pvault_tg::render::keyboard(&view.id, true, rendered.truncated);
    OutboundJob::SendCard {
        approval_id: view.id.clone(),
        rendered,
        reply_markup,
    }
}

// ---------------------------------------------------------------------------
// T2.4: authorization and the outbound queue.
// ---------------------------------------------------------------------------

#[test]
fn unauthorized_user_or_chat_makes_no_api_call() {
    let bad = [
        // Another user in their own private chat.
        text_update(1, 7, private_chat(7), "/status"),
        // The right user, but in a group.
        text_update(
            2,
            USER,
            Chat {
                id: USER,
                kind: "group".to_owned(),
            },
            "/status",
        ),
        // The right user id as chat, but from someone else.
        text_update(3, 7, private_chat(USER), "/pending"),
        // The right sender in another private chat.
        text_update(4, USER, private_chat(9), "/status"),
        // A callback from another user on the right chat.
        callback_update(
            5,
            7,
            Message {
                message_id: 100,
                chat: private_chat(USER),
                from: None,
                text: Some("x".into()),
                entities: None,
                reply_markup: None,
            },
            "a:K7Q2M9XD",
        ),
        // A callback without its message (chat unknown).
        Update {
            update_id: 6,
            message: None,
            callback_query: Some(CallbackQuery {
                id: "cbq".into(),
                from: user(USER),
                message: None,
                data: Some("a:K7Q2M9XD".into()),
            }),
        },
        // A message without a sender.
        Update {
            update_id: 7,
            message: Some(Message {
                message_id: 1,
                chat: private_chat(USER),
                from: None,
                text: Some("/status".into()),
                entities: None,
                reply_markup: None,
            }),
            callback_query: None,
        },
        // Neither a message nor a callback.
        Update {
            update_id: 8,
            message: None,
            callback_query: None,
        },
    ];
    for u in &bad {
        assert!(!authorize_update(u, USER), "{u:?}");
    }
    assert!(authorize_update(
        &text_update(9, USER, private_chat(USER), "/status"),
        USER
    ));

    // Fed through the coordinator, none of them reaches Telegram or the engine.
    let mut h = Harness::new(Mode::Approve);
    h.ready(false);
    h.engine(EngineEvent::Requested {
        approval: sample_view(),
    });
    h.flush();
    let before = h.mock.calls().len();
    for u in bad {
        h.update(u);
    }
    assert_eq!(h.queue.len(), 0);
    h.flush();
    assert_eq!(h.mock.calls().len(), before);
    assert!(h.cmds().is_empty());
}

#[test]
fn outbound_answer_callback_has_priority() {
    let mock = MockTelegram::new();
    let queue = OutboundQueue::new();
    assert!(queue.push(OutboundJob::SendText { html: "one".into() }));
    assert!(queue.push(OutboundJob::EditText {
        message_id: 7,
        html: "two".into()
    }));
    assert!(queue.push(OutboundJob::AnswerCallback {
        callback_query_id: "cbq".into(),
        text: "✅ approved".into()
    }));
    assert_eq!(queue.len(), 3);
    assert!(drain_queue(&queue, &mock).is_empty());
    assert_eq!(queue.len(), 0);
    let calls = mock.calls();
    assert_eq!(
        calls,
        vec![
            Call::AnswerCallbackQuery {
                callback_query_id: "cbq".into(),
                text: "✅ approved".into()
            },
            Call::SendMessage {
                chat_id: USER,
                html: "one".into(),
                reply_markup: None
            },
            Call::EditMessageText {
                chat_id: USER,
                message_id: 7,
                html: "two".into()
            },
        ]
    );
    // An empty queue waits at most `wait` and reports nothing done.
    let (tx, _rx) = mpsc::channel();
    let (sleeper, _) = recording_sleeper();
    assert!(!queue.process_next(&mock, USER, &tx, &sleeper, Duration::from_millis(10)));
}

#[test]
fn outbound_cap_128_drops_excess() {
    assert_eq!(OUTBOUND_CAP, 128);
    let queue = OutboundQueue::new();
    for i in 0..OUTBOUND_CAP {
        assert!(queue.push(OutboundJob::SendText {
            html: format!("m{i}")
        }));
    }
    assert!(!queue.push(OutboundJob::SendText { html: "x".into() }));
    assert!(!queue.push(OutboundJob::EditText {
        message_id: 1,
        html: "x".into()
    }));
    assert_eq!(queue.len(), OUTBOUND_CAP);
    // Callback answers have their own deque and still get through.
    assert!(queue.push(OutboundJob::AnswerCallback {
        callback_query_id: "cbq".into(),
        text: "t".into()
    }));
    assert_eq!(queue.len(), OUTBOUND_CAP + 1);
    // Clones share the same queue.
    let clone = queue.clone();
    assert_eq!(clone.len(), OUTBOUND_CAP + 1);
}

#[test]
fn send_card_rejects_unexpected_entity_types() {
    assert_eq!(
        ALLOWED_ENTITY_TYPES,
        ["bold", "code", "italic", "expandable_blockquote"]
    );
    let view = sample_view();
    let job = send_card_job(&view, 1_000);
    let OutboundJob::SendCard {
        rendered,
        reply_markup,
        ..
    } = job.clone()
    else {
        unreachable!()
    };
    let (_, entities) = parse_tg_html(&rendered.html);
    let good = Message {
        message_id: 900,
        chat: private_chat(USER),
        from: None,
        text: Some(rendered.plain_text.clone()),
        entities: Some(entities.clone()),
        reply_markup: reply_markup.clone(),
    };
    let mut spoiler = good.clone();
    spoiler.entities.as_mut().unwrap().push(MessageEntity {
        kind: "spoiler".into(),
        offset: 0,
        length: 2,
        extra: Default::default(),
    });
    let mut link = good.clone();
    link.entities.as_mut().unwrap()[0] = MessageEntity {
        kind: "text_link".into(),
        offset: 0,
        length: 2,
        extra: [("url".to_owned(), serde_json::json!("https://evil"))]
            .into_iter()
            .collect(),
    };
    let mut other_text = good.clone();
    other_text.text = Some(format!("{} ", rendered.plain_text));
    let mut no_markup = good.clone();
    no_markup.reply_markup = None;

    let mock = MockTelegram::new();
    let queue = OutboundQueue::new();
    for bad in [spoiler, link, other_text, no_markup] {
        mock.push_send_result(Ok(bad));
        assert!(queue.push(job.clone()));
        assert!(drain_queue(&queue, &mock).is_empty());
    }
    // A faithful echo pairs.
    mock.push_send_result(Ok(good));
    assert!(queue.push(job));
    let sent = sent_of(drain_queue(&queue, &mock));
    assert_eq!(
        sent,
        vec![SentMessage {
            approval_id: view.id.clone(),
            message_id: 900,
            card: SentCard {
                expected_plain_text: rendered.plain_text,
                expected_entities: entities,
                expected_reply_markup: reply_markup,
            },
        }]
    );
}

#[test]
fn overlapping_send_cards_pair_by_message_id() {
    let view = sample_view();
    let mock = MockTelegram::new();
    let queue = OutboundQueue::new();
    let first = send_card_job(&view, 1_000);
    let second = send_card_job(&view, 1_100);
    assert!(queue.push(first.clone()));
    assert!(queue.push(second.clone()));
    let sent = sent_of(drain_queue(&queue, &mock));
    assert_eq!(sent.len(), 2);
    for (s, job) in sent.iter().zip([first, second]) {
        let OutboundJob::SendCard { rendered, .. } = job else {
            unreachable!()
        };
        assert_eq!(s.approval_id, "K7Q2M9XD");
        assert_eq!(s.card.expected_plain_text, rendered.plain_text);
    }
    assert_eq!((sent[0].message_id, sent[1].message_id), (100, 101));
    assert!(sent[0].card.expected_plain_text.contains("(180 s)"));
    assert!(sent[1].card.expected_plain_text.contains("(80 s)"));
}

#[test]
fn retry_after_is_clamped_and_retried() {
    assert_eq!(OUTBOUND_RETRY_SECS, [1, 2, 5, 30]);
    let view = sample_view();
    let mock = MockTelegram::new();
    let queue = OutboundQueue::new();
    let (tx, rx) = mpsc::channel();
    let (sleeper, slept) = recording_sleeper();

    mock.push_send_result(Err(TgError::RetryAfter(3600)));
    mock.push_send_result(Err(TgError::RetryAfter(0)));
    assert!(queue.push(send_card_job(&view, 1_000)));
    assert!(queue.process_next(&mock, USER, &tx, &sleeper, Duration::ZERO));
    assert_eq!(*slept.lock().unwrap(), secs(&[60, 1]));
    assert_eq!(mock.calls().len(), 3);
    assert!(matches!(rx.try_recv(), Ok(CoordinatorMsg::Sent(_))));

    // Network errors back off 1, 2, 5, 30 s, then the job is dropped.
    slept.lock().unwrap().clear();
    for _ in 0..5 {
        mock.push_send_result(Err(TgError::Network("down".into())));
    }
    assert!(queue.push(send_card_job(&view, 1_000)));
    assert!(queue.process_next(&mock, USER, &tx, &sleeper, Duration::ZERO));
    assert_eq!(*slept.lock().unwrap(), secs(&[1, 2, 5, 30]));
    assert_eq!(mock.calls().len(), 3 + 5);
    assert!(rx.try_recv().is_err());

    // Any other API error drops the job at once.
    slept.lock().unwrap().clear();
    mock.push_send_result(Err(TgError::Api {
        code: 400,
        description: "Bad Request".into(),
    }));
    assert!(queue.push(send_card_job(&view, 1_000)));
    assert!(queue.process_next(&mock, USER, &tx, &sleeper, Duration::ZERO));
    assert!(slept.lock().unwrap().is_empty());
    assert_eq!(mock.calls().len(), 3 + 5 + 1);
    assert!(rx.try_recv().is_err());
}

// ---------------------------------------------------------------------------
// T2.5: coordinator card lifecycle.
// ---------------------------------------------------------------------------

use std::time::Instant;

use pentimento_agent_vault::approver::engine::{EngineCmd, EngineEvent};
use pentimento_agent_vault::approver::ndjson::{ApproverInfo, EngineState, ResultCmd};
use pentimento_agent_vault::ipc::proto::{ApprovalOutcome, ApprovalView};
use pvault_tg::config::Mode;
use pvault_tg::render::{keyboard, render_card, render_closed, NO_LONGER_PENDING};

const NOW_UNIX: u64 = 1_000;
const ID: &str = "K7Q2M9XD";

/// Records every command the coordinator sends to the engine.
#[derive(Clone, Default)]
struct RecordingSink(Arc<Mutex<Vec<EngineCmd>>>);

impl EngineSink for RecordingSink {
    fn send(&self, cmd: EngineCmd) -> pentimento_agent_vault::PvResult<()> {
        self.0.lock().unwrap().push(cmd);
        Ok(())
    }
}

/// A coordinator wired to a mock Telegram through a real outbound queue.
struct Harness {
    coord: Coordinator<RecordingSink>,
    sink: RecordingSink,
    queue: OutboundQueue,
    mock: MockTelegram,
    now: Instant,
}

impl Harness {
    fn new(mode: Mode) -> Self {
        Self::with(mode, false)
    }

    fn with(mode: Mode, notify_lock_events: bool) -> Self {
        let sink = RecordingSink::default();
        let queue = OutboundQueue::new();
        let coord = Coordinator::new(
            BridgeSettings {
                allowed_user_id: USER,
                mode,
                notify_lock_events,
            },
            sink.clone(),
            queue.clone(),
        );
        Self {
            coord,
            sink,
            queue,
            mock: MockTelegram::new(),
            now: Instant::now(),
        }
    }

    fn engine(&mut self, ev: EngineEvent) {
        self.coord
            .handle(CoordinatorMsg::Engine(ev), self.now, NOW_UNIX);
    }

    fn update(&mut self, u: Update) {
        self.coord
            .handle(CoordinatorMsg::Update(u), self.now, NOW_UNIX);
    }

    fn ready(&mut self, notify_only: bool) {
        self.engine(EngineEvent::State(EngineState::Ready {
            approver: ApproverInfo {
                name: "telegram".into(),
                fingerprint: "1A2B".into(),
                notify_only,
                tools: Vec::new(),
            },
            ttl_remaining_secs: Some(840),
        }));
    }

    fn request(&mut self, view: ApprovalView) {
        self.engine(EngineEvent::Requested { approval: view });
    }

    fn resolve(&mut self, id: &str, outcome: ApprovalOutcome, by: Option<&str>) {
        self.engine(EngineEvent::Resolved {
            id: id.into(),
            outcome,
            resolved_by: by.map(str::to_owned),
        });
    }

    /// Runs the outbound worker until the queue is empty, feeding every
    /// send confirmation back to the coordinator.
    fn flush(&mut self) {
        loop {
            let msgs = drain_queue(&self.queue, &self.mock);
            if msgs.is_empty() && self.queue.is_empty() {
                return;
            }
            for m in msgs {
                self.coord.handle(m, self.now, NOW_UNIX);
            }
        }
    }

    fn cmds(&self) -> Vec<EngineCmd> {
        self.sink.0.lock().unwrap().clone()
    }

    /// `(html, reply_markup)` of every `sendMessage`.
    fn sends(&self) -> Vec<(String, Option<InlineKeyboardMarkup>)> {
        self.mock
            .calls()
            .into_iter()
            .filter_map(|c| match c {
                Call::SendMessage {
                    html, reply_markup, ..
                } => Some((html, reply_markup)),
                _ => None,
            })
            .collect()
    }

    /// `(message_id, html)` of every `editMessageText`.
    fn edits(&self) -> Vec<(i64, String)> {
        self.mock
            .calls()
            .into_iter()
            .filter_map(|c| match c {
                Call::EditMessageText {
                    message_id, html, ..
                } => Some((message_id, html)),
                _ => None,
            })
            .collect()
    }

    /// `(callback_query_id, text)` of every `answerCallbackQuery`.
    fn answers(&self) -> Vec<(String, String)> {
        self.mock
            .calls()
            .into_iter()
            .filter_map(|c| match c {
                Call::AnswerCallbackQuery {
                    callback_query_id,
                    text,
                } => Some((callback_query_id, text)),
                _ => None,
            })
            .collect()
    }

    /// The message Telegram would attach to a tap on `message_id` of `id`.
    fn card_message(&self, id: &str, message_id: i64) -> Message {
        let sent = &self.coord.cards[id].messages[&message_id];
        Message {
            message_id,
            chat: private_chat(USER),
            from: Some(User {
                id: 1,
                is_bot: true,
                username: None,
            }),
            text: Some(sent.expected_plain_text.clone()),
            entities: (!sent.expected_entities.is_empty()).then(|| sent.expected_entities.clone()),
            reply_markup: sent.expected_reply_markup.clone(),
        }
    }
}

fn view_with_id(id: &str) -> ApprovalView {
    let mut v = sample_view();
    v.id = id.into();
    v
}

/// The `n`th valid approval id (Crockford base32).
fn nth_id(n: usize) -> String {
    const ALPHABET: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    (0..8)
        .map(|i| ALPHABET[(n >> (5 * (7 - i))) & 31] as char)
        .collect()
}

fn buttons(kb: &Option<InlineKeyboardMarkup>) -> Vec<(String, String)> {
    kb.iter()
        .flat_map(|k| k.inline_keyboard.iter().flatten())
        .map(|b| (b.text.clone(), b.callback_data.clone().unwrap_or_default()))
        .collect()
}

#[test]
fn requested_card_renders_every_field_with_both_buttons() {
    let mut h = Harness::new(Mode::Approve);
    h.ready(false);
    h.request(sample_view());
    assert_eq!(h.queue.len(), 1);
    h.flush();
    let sends = h.sends();
    assert_eq!(sends.len(), 1);
    let (html, kb) = &sends[0];
    assert_eq!(*html, render_card(&sample_view(), NOW_UNIX).html);
    for part in [
        "<code>K7Q2M9XD</code>",
        "<b>tool</b> <code>gh</code>",
        "<code>/usr/bin/gh</code>",
        "🔐 <code>gh pr '' '&lt;&amp;&quot;&gt;'</code>\n",
        "<blockquote expandable>",
        "<code>/w</code>",
        "<code>host</code>",
        "pid=7",
        "😀",
        "<code>approve_prefixes: pr</code>",
        "<code>API ← api.dev</code>",
        "⚠️ CHANGED <b>config</b> <code>/w/.env</code> <code>absent</code>",
        "(180 s)",
    ] {
        assert!(html.contains(part), "{part} missing from {html}");
    }
    assert_eq!(
        buttons(kb),
        vec![
            ("✅ Approve".to_owned(), format!("a:{ID}")),
            ("❌ Deny".to_owned(), format!("d:{ID}")),
        ]
    );
    let card = &h.coord.cards[ID];
    assert!(!card.truncated);
    assert_eq!(card.view, sample_view());
    assert_eq!(card.messages.keys().copied().collect::<Vec<_>>(), vec![100]);
    assert_eq!(
        card.messages[&100].expected_plain_text,
        render_card(&sample_view(), NOW_UNIX).plain_text
    );
    // A repeated `requested` for an open card sends nothing new.
    h.request(sample_view());
    h.flush();
    assert_eq!(h.sends().len(), 1);
}

#[test]
fn truncated_card_has_deny_only() {
    let mut daemon_cut = view_with_id(ID);
    daemon_cut.argv[1] = "aaaa…(+1234 bytes)".into();
    let mut too_big = view_with_id("H2N8B4QW");
    too_big.argv = (0..40).map(|i| format!("{i}{}", "x".repeat(200))).collect();
    assert!(!render_card(&view_with_id(ID), NOW_UNIX).truncated);

    let mut h = Harness::new(Mode::Approve);
    h.ready(false);
    h.request(daemon_cut);
    h.request(too_big);
    h.flush();
    let sends = h.sends();
    assert_eq!(sends.len(), 2);
    assert_eq!(
        buttons(&sends[0].1),
        vec![("❌ Deny".to_owned(), format!("d:{ID}"))]
    );
    assert_eq!(
        buttons(&sends[1].1),
        vec![("❌ Deny".to_owned(), "d:H2N8B4QW".to_owned())]
    );
    assert!(h.coord.cards[ID].truncated);
    assert!(h.coord.cards["H2N8B4QW"].truncated);
    assert!(sends[1].0.contains("truncated"));
}

#[test]
fn notify_only_mode_and_session_have_no_keyboard() {
    // Config notify-only.
    let mut h = Harness::new(Mode::NotifyOnly);
    h.ready(false);
    h.request(sample_view());
    h.flush();
    assert_eq!(h.sends()[0].1, None);
    assert!(h.coord.recent_warnings().is_empty());

    // Config approve, but the daemon says notify-only: one warning only.
    let mut h = Harness::new(Mode::Approve);
    h.ready(true);
    h.ready(true);
    h.request(sample_view());
    h.flush();
    assert_eq!(h.sends()[0].1, None);
    assert_eq!(h.coord.recent_warnings().len(), 1);
    assert!(h.coord.recent_warnings()[0].contains("notify-only"));
    assert_eq!(h.coord.cards[ID].messages[&100].expected_reply_markup, None);
}

#[test]
fn resolved_edits_every_message_and_removes_keyboard() {
    assert_eq!(RECENTLY_RESOLVED_CAP, 128);
    let mut h = Harness::new(Mode::Approve);
    h.ready(false);
    h.request(sample_view());
    h.flush();
    // A second message for the same card (as `/pending` would send).
    let second = h.coord.cards[ID].messages[&100].clone();
    h.coord.handle(
        CoordinatorMsg::Sent(SentMessage {
            approval_id: ID.into(),
            message_id: 555,
            card: second,
        }),
        h.now,
        NOW_UNIX,
    );
    h.resolve(ID, ApprovalOutcome::Approved, Some("approver:telegram"));
    assert!(!h.coord.cards.contains_key(ID));
    h.flush();
    let closed = render_closed(&sample_view(), "✅ Approved by telegram", NOW_UNIX);
    let mut edits = h.edits();
    edits.sort();
    assert_eq!(edits, vec![(100, closed.clone()), (555, closed)]);
    assert!(h.coord.recently_resolved.iter().any(|(id, _)| id == ID));

    // Resolving an unknown id is a no-op; admin attribution is spelled out.
    h.resolve("H2N8B4QW", ApprovalOutcome::Denied, Some("admin"));
    h.request(view_with_id("H2N8B4QW"));
    h.flush();
    h.resolve("H2N8B4QW", ApprovalOutcome::Denied, Some("admin"));
    h.flush();
    assert!(h
        .edits()
        .last()
        .unwrap()
        .1
        .ends_with("❌ Denied by admin (pvault)"));

    // `recently_resolved` keeps the last 128 ids.
    for n in 0..RECENTLY_RESOLVED_CAP + 5 {
        let id = nth_id(n);
        h.request(view_with_id(&id));
        h.flush();
        h.resolve(&id, ApprovalOutcome::Cancelled, None);
        h.flush();
    }
    assert_eq!(h.coord.recently_resolved.len(), RECENTLY_RESOLVED_CAP);
    assert_eq!(
        h.coord.recently_resolved.back().unwrap().0,
        nth_id(RECENTLY_RESOLVED_CAP + 4)
    );
}

#[test]
fn late_sent_message_after_resolved_is_edited() {
    let mut h = Harness::new(Mode::Approve);
    h.ready(false);
    h.request(sample_view());
    // Resolved before the worker has sent the card.
    h.resolve(ID, ApprovalOutcome::Timeout, None);
    assert!(h.edits().is_empty());
    h.flush();
    assert_eq!(h.sends().len(), 1);
    assert_eq!(
        h.edits(),
        vec![(100, render_closed(&sample_view(), "⏱ Timed out", NOW_UNIX))]
    );
    assert!(!h.coord.cards.contains_key(ID));
}

#[test]
fn reconnect_snapshot_closes_vanished_and_opens_new() {
    let mut h = Harness::new(Mode::Approve);
    h.ready(false);
    h.request(sample_view());
    h.flush();
    let other = view_with_id("H2N8B4QW");
    h.ready(false);
    h.engine(EngineEvent::Snapshot {
        items: vec![other.clone()],
    });
    h.flush();
    assert_eq!(
        h.edits(),
        vec![(
            100,
            render_closed(&sample_view(), NO_LONGER_PENDING, NOW_UNIX)
        )]
    );
    assert!(!h.coord.cards.contains_key(ID));
    assert!(h.coord.cards.contains_key("H2N8B4QW"));
    let sends = h.sends();
    assert_eq!(sends.len(), 2);
    assert_eq!(sends[1].0, render_card(&other, NOW_UNIX).html);
    assert_eq!(sends[1].1, keyboard("H2N8B4QW", true, false));
    // The same snapshot again changes nothing.
    h.engine(EngineEvent::Snapshot { items: vec![other] });
    h.flush();
    assert_eq!(h.sends().len(), 2);
    assert_eq!(h.edits().len(), 1);
}

// ---------------------------------------------------------------------------
// T2.6: callbacks.
// ---------------------------------------------------------------------------

impl Harness {
    /// A tap with `data` on `message`, as update `update_id` (callback
    /// query id `cbq-<update_id>`).
    fn tap(&mut self, update_id: i64, message: Message, data: &str) {
        self.update(callback_update(update_id, USER, message, data));
    }

    fn result(&mut self, id: &str, approve: bool, ok: bool, code: Option<&str>) {
        self.engine(EngineEvent::Result {
            cmd: if approve {
                ResultCmd::Approve
            } else {
                ResultCmd::Deny
            },
            id: id.into(),
            ok,
            code: code.map(str::to_owned),
            message: None,
        });
    }

    /// An approve-mode harness with `view` sent as message 100.
    fn with_card(view: ApprovalView) -> Self {
        let mut h = Self::new(Mode::Approve);
        h.ready(false);
        h.request(view);
        h.flush();
        h
    }
}

fn answer(cbq: &str, text: &str) -> (String, String) {
    (cbq.to_owned(), text.to_owned())
}

#[test]
fn callback_on_untracked_message_is_dropped() {
    let mut h = Harness::with_card(sample_view());
    let good = h.card_message(ID, 100);
    let mut other_message = good.clone();
    other_message.message_id = 999;
    h.tap(1, other_message, &format!("a:{ID}"));
    // An unknown approval id, bad callback data, and a callback without data.
    h.tap(2, good.clone(), "a:H2N8B4QW");
    h.tap(3, good.clone(), &format!("x:{ID}"));
    h.tap(4, good.clone(), "a:k7q2m9xd");
    let mut no_data = callback_update(5, USER, good, "");
    no_data.callback_query.as_mut().unwrap().data = None;
    h.update(no_data);
    h.flush();
    assert!(h.answers().is_empty());
    assert!(h.cmds().is_empty());
    assert!(h.coord.pending_callbacks.is_empty());
    assert_eq!(h.sends().len(), 1);
}

#[test]
fn tampered_text_entities_or_markup_refused_and_resent() {
    let mut h = Harness::with_card(sample_view());
    let good = h.card_message(ID, 100);

    let mut edited = good.clone();
    edited.text = Some(edited.text.unwrap().replace("pr", "PR"));
    let mut spoiler = good.clone();
    spoiler.entities.as_mut().unwrap().push(MessageEntity {
        kind: "spoiler".into(),
        offset: 0,
        length: 4,
        extra: Default::default(),
    });
    let mut link = good.clone();
    link.entities.as_mut().unwrap()[0] = MessageEntity {
        kind: "text_link".into(),
        offset: 0,
        length: 2,
        extra: [("url".to_owned(), serde_json::json!("https://evil"))]
            .into_iter()
            .collect(),
    };
    let mut swapped = good.clone();
    swapped.reply_markup.as_mut().unwrap().inline_keyboard[0][0].text = "❌ Deny".into();
    let mut inaccessible = good.clone();
    inaccessible.text = None;
    inaccessible.entities = None;
    inaccessible.reply_markup = None;

    let cases = [edited, spoiler, link, swapped, inaccessible];
    for (n, tampered) in cases.into_iter().enumerate() {
        let n = i64::try_from(n).unwrap() + 1;
        h.tap(n, tampered, &format!("a:{ID}"));
        h.flush();
        assert_eq!(
            h.answers().last().unwrap(),
            &answer(&format!("cbq-{n}"), "⚠️ card was modified — re-sending")
        );
        // A fresh card went out and is tracked alongside the old message.
        let sends = h.sends();
        assert_eq!(sends.len(), usize::try_from(n).unwrap() + 1);
        assert_eq!(
            sends.last().unwrap().0,
            render_card(&sample_view(), NOW_UNIX).html
        );
        assert_eq!(
            sends.last().unwrap().1,
            keyboard(ID, true, false),
            "re-sent with both buttons"
        );
        assert_eq!(
            h.coord.cards[ID].messages.len(),
            usize::try_from(n).unwrap() + 1
        );
    }
    assert!(h.cmds().is_empty());
    assert!(h.coord.pending_callbacks.is_empty());
    assert_eq!(
        h.coord
            .recent_warnings()
            .iter()
            .filter(|w| w.contains("modified"))
            .count(),
        5
    );
    // The untouched original still works.
    h.tap(10, good, &format!("a:{ID}"));
    assert_eq!(h.cmds(), vec![EngineCmd::Approve(ID.into())]);
}

#[test]
fn truncated_card_refuses_approve_callback() {
    let mut view = sample_view();
    view.argv[1] = "aaaa…(+1234 bytes)".into();
    let mut h = Harness::with_card(view);
    let msg = h.card_message(ID, 100);
    // Even a forged Approve on the original message is refused.
    h.tap(1, msg.clone(), &format!("a:{ID}"));
    h.flush();
    assert_eq!(
        h.answers(),
        vec![answer("cbq-1", "⚠️ truncated — review locally")]
    );
    assert!(h.cmds().is_empty());
    // Deny still works.
    h.tap(2, msg, &format!("d:{ID}"));
    assert_eq!(h.cmds(), vec![EngineCmd::Deny(ID.into())]);
}

#[test]
fn notify_only_ignores_callbacks() {
    for (mode, session_notify_only) in [(Mode::NotifyOnly, false), (Mode::Approve, true)] {
        let mut h = Harness::new(mode);
        h.ready(session_notify_only);
        h.request(sample_view());
        h.flush();
        let msg = h.card_message(ID, 100);
        h.tap(1, msg.clone(), &format!("a:{ID}"));
        h.tap(2, msg, &format!("d:{ID}"));
        h.flush();
        assert!(h.answers().is_empty());
        assert!(h.cmds().is_empty());
        assert!(h.coord.pending_callbacks.is_empty());
    }
}

#[test]
fn tap_answers_once_result_first() {
    let mut h = Harness::with_card(sample_view());
    let msg = h.card_message(ID, 100);
    h.tap(1, msg, &format!("a:{ID}"));
    assert_eq!(h.cmds(), vec![EngineCmd::Approve(ID.into())]);
    let pending = &h.coord.pending_callbacks[ID];
    assert_eq!(pending.callback_query_id, "cbq-1");
    assert!(pending.approve);
    assert_eq!(pending.deadline, h.now + CALLBACK_ANSWER_DEADLINE);
    assert_eq!(CALLBACK_ANSWER_DEADLINE, Duration::from_secs(10));

    h.result(ID, true, true, None);
    h.resolve(ID, ApprovalOutcome::Approved, Some("approver:telegram"));
    h.flush();
    assert_eq!(h.answers(), vec![answer("cbq-1", "✅ approved")]);
    assert!(h.coord.pending_callbacks.is_empty());
    assert_eq!(h.edits().len(), 1);

    // Failure results map to their own answers.
    for (n, (approve, code, text)) in [
        (false, Some("approval_not_found"), "⚠️ not pending"),
        (true, Some("not_ready"), "⚠️ not_ready"),
        (false, None, "❌ denied"),
    ]
    .into_iter()
    .enumerate()
    {
        let id = nth_id(n);
        let mut h = Harness::with_card(view_with_id(&id));
        let msg = h.card_message(&id, 100);
        h.tap(1, msg, &format!("{}:{id}", if approve { "a" } else { "d" }));
        h.result(&id, approve, code.is_none(), code);
        h.flush();
        assert_eq!(h.answers(), vec![answer("cbq-1", text)]);
    }
}

#[test]
fn tap_answers_once_resolved_first() {
    for (outcome, text) in [
        (ApprovalOutcome::Denied, "❌ denied"),
        (ApprovalOutcome::Approved, "✅ approved"),
        (ApprovalOutcome::Timeout, "⏱ timed out"),
        (ApprovalOutcome::Cancelled, "🚫 cancelled"),
    ] {
        let mut h = Harness::with_card(sample_view());
        let msg = h.card_message(ID, 100);
        h.tap(1, msg, &format!("d:{ID}"));
        assert_eq!(h.cmds(), vec![EngineCmd::Deny(ID.into())]);
        h.resolve(ID, outcome, Some("approver:telegram"));
        h.result(ID, false, true, None);
        h.result(ID, false, false, Some("approval_not_found"));
        h.flush();
        assert_eq!(h.answers(), vec![answer("cbq-1", text)]);
        assert!(h.coord.pending_callbacks.is_empty());
        // No late-error chat message either.
        assert_eq!(h.sends().len(), 1);
    }
}

#[test]
fn duplicate_tap_gets_already_in_progress() {
    let mut h = Harness::with_card(sample_view());
    let msg = h.card_message(ID, 100);
    h.tap(1, msg.clone(), &format!("a:{ID}"));
    h.tap(2, msg.clone(), &format!("d:{ID}"));
    h.flush();
    assert_eq!(h.cmds(), vec![EngineCmd::Approve(ID.into())]);
    assert_eq!(h.answers(), vec![answer("cbq-2", "⏳ already in progress")]);
    h.result(ID, true, true, None);
    h.flush();
    assert_eq!(
        h.answers(),
        vec![
            answer("cbq-2", "⏳ already in progress"),
            answer("cbq-1", "✅ approved")
        ]
    );
}

#[test]
fn callback_deadline_answers_sent_and_posts_late_error() {
    let mut h = Harness::with_card(sample_view());
    let msg = h.card_message(ID, 100);
    h.tap(1, msg, &format!("a:{ID}"));
    h.coord.tick(h.now + Duration::from_secs(9));
    h.flush();
    assert!(h.answers().is_empty());
    h.coord.tick(h.now + CALLBACK_ANSWER_DEADLINE);
    h.flush();
    assert_eq!(h.answers(), vec![answer("cbq-1", "⏳ sent")]);
    assert!(h.coord.pending_callbacks.is_empty());
    h.coord.tick(h.now + Duration::from_secs(30));

    // The late failure is posted to the chat once.
    h.result(ID, true, false, Some("vault_locked"));
    h.result(ID, true, false, Some("vault_locked"));
    h.flush();
    assert_eq!(h.answers().len(), 1);
    let sends = h.sends();
    assert_eq!(sends.len(), 2);
    assert_eq!(sends[1], (format!("⚠️ {ID}: vault_locked"), None));

    // A late success posts nothing.
    let mut h = Harness::with_card(sample_view());
    let msg = h.card_message(ID, 100);
    h.tap(1, msg, &format!("a:{ID}"));
    h.coord.tick(h.now + CALLBACK_ANSWER_DEADLINE);
    h.result(ID, true, true, None);
    h.flush();
    assert_eq!(h.answers(), vec![answer("cbq-1", "⏳ sent")]);
    assert_eq!(h.sends().len(), 1);
}

#[test]
fn pending_resend_pairs_each_message_without_false_tamper() {
    let mut h = Harness::with_card(sample_view());
    // A second message for the same card, rendered 50 s later.
    let later = sent_of(drain_queue(
        &{
            let q = OutboundQueue::new();
            q.push(send_card_job(&sample_view(), NOW_UNIX + 50));
            q
        },
        &h.mock,
    ))
    .pop()
    .unwrap();
    assert_eq!(later.message_id, 101);
    h.coord
        .handle(CoordinatorMsg::Sent(later), h.now, NOW_UNIX + 50);
    let old = h.card_message(ID, 100);
    let new = h.card_message(ID, 101);
    assert_ne!(old.text, new.text);
    assert!(new.text.as_deref().unwrap().contains("(130 s)"));

    h.tap(1, old, &format!("a:{ID}"));
    assert_eq!(h.cmds(), vec![EngineCmd::Approve(ID.into())]);
    h.tap(2, new, &format!("a:{ID}"));
    h.flush();
    assert_eq!(h.answers(), vec![answer("cbq-2", "⏳ already in progress")]);
    assert!(h.coord.recent_warnings().is_empty());
}

// ---------------------------------------------------------------------------
// T2.7: chat commands, lock events, startup drain and poller.
// ---------------------------------------------------------------------------

impl Harness {
    fn say(&mut self, update_id: i64, text: &str) {
        self.update(text_update(update_id, USER, private_chat(USER), text));
    }
}

#[test]
fn status_pending_start_commands() {
    let mut h = Harness::with_card(sample_view());
    assert_eq!(h.sends().len(), 1);

    h.say(1, "/status");
    h.flush();
    let (html, kb) = h.sends().pop().unwrap();
    assert_eq!(kb, None);
    for part in [
        "<code>ready</code>",
        "<code>840 s</code>",
        "pending: <code>1</code>",
        "<code>telegram</code>",
        "mode: <code>approve</code>",
    ] {
        assert!(html.contains(part), "{part} missing from {html}");
    }
    // The bot-name suffix is accepted; the TTL follows heartbeats.
    h.engine(EngineEvent::Status {
        locked: false,
        ttl_remaining_secs: Some(600),
        pending_approvals: 1,
    });
    h.say(2, "/status@pvault_test_bot");
    h.flush();
    assert!(h.sends().pop().unwrap().0.contains("<code>600 s</code>"));

    // /pending re-sends every open card, oldest first, and tracks the new
    // message.
    let mut newer = view_with_id("H2N8B4QW");
    newer.created_unix += 1;
    h.request(newer);
    h.flush();
    let before = h.sends().len();
    h.say(3, "/pending");
    h.flush();
    let sends = h.sends();
    assert_eq!(sends.len(), before + 2);
    assert_eq!(sends[before].0, render_card(&sample_view(), NOW_UNIX).html);
    assert_eq!(sends[before].1, keyboard(ID, true, false));
    assert_eq!(h.coord.cards[ID].messages.len(), 2);
    assert_eq!(h.coord.cards["H2N8B4QW"].messages.len(), 2);

    // /start prints help; other text is ignored.
    h.say(4, "/start");
    h.flush();
    let help = h.sends().pop().unwrap().0;
    assert!(
        help.contains("/status") && help.contains("/pending"),
        "{help}"
    );
    let before = h.mock.calls().len();
    h.say(5, "hello");
    h.say(6, "/unknown");
    h.flush();
    assert_eq!(h.mock.calls().len(), before);

    // With nothing pending, /pending says so; /status shows notify-only.
    let mut h = Harness::new(Mode::Approve);
    h.ready(true);
    h.say(1, "/pending");
    h.say(2, "/status");
    h.flush();
    let sends = h.sends();
    assert_eq!(sends.len(), 2);
    assert!(
        sends[0].0.contains("no pending approvals"),
        "{}",
        sends[0].0
    );
    assert!(
        sends[1].0.contains("mode: <code>notify-only"),
        "{}",
        sends[1].0
    );
    assert!(
        sends[1].0.contains("pending: <code>0</code>"),
        "{}",
        sends[1].0
    );
}

fn lock_cycle(h: &mut Harness) {
    h.ready(false);
    h.engine(EngineEvent::State(EngineState::Connecting));
    h.engine(EngineEvent::State(EngineState::Locked));
    h.engine(EngineEvent::State(EngineState::Locked));
    h.engine(EngineEvent::State(EngineState::Disconnected {
        reason: "daemon_unreachable".into(),
        retry_in_secs: 1,
    }));
    h.engine(EngineEvent::State(EngineState::Connecting));
    h.ready(false);
    h.flush();
}

#[test]
fn lock_events_notify_when_enabled() {
    let mut h = Harness::with(Mode::Approve, true);
    lock_cycle(&mut h);
    assert_eq!(
        h.sends(),
        vec![
            ("🔒 vault locked".to_owned(), None),
            ("🔓 vault unlocked".to_owned(), None)
        ]
    );
}

#[test]
fn lock_events_silent_by_default() {
    let mut h = Harness::new(Mode::Approve);
    lock_cycle(&mut h);
    assert!(h.mock.calls().is_empty());
}

fn update_n(update_id: i64) -> Update {
    text_update(update_id, USER, private_chat(USER), "/status")
}

#[test]
fn startup_drain_retries_and_handles_empty() {
    assert_eq!(DRAIN_BACKOFF_SECS, [1, 2, 5, 30]);
    let mock = MockTelegram::new();
    mock.push_updates(Err(TgError::Network("down".into())));
    mock.push_updates(Err(TgError::Network("down".into())));
    mock.push_updates(Ok(Vec::new()));
    let (sleeper, slept) = recording_sleeper();
    assert_eq!(drain_stale_updates(&mock, &sleeper), None);
    assert_eq!(*slept.lock().unwrap(), secs(&[1, 2]));
    let drain_call = Call::GetUpdates {
        offset: Some(-1),
        timeout_secs: 0,
    };
    assert_eq!(mock.calls(), vec![drain_call.clone(); 3]);

    // Stale updates only move the offset past them.
    let mock = MockTelegram::new();
    mock.push_updates(Err(TgError::RetryAfter(500)));
    mock.push_updates(Ok(vec![update_n(5), update_n(9)]));
    let (sleeper, slept) = recording_sleeper();
    assert_eq!(drain_stale_updates(&mock, &sleeper), Some(10));
    assert_eq!(*slept.lock().unwrap(), secs(&[60]));
    assert_eq!(mock.calls(), vec![drain_call; 2]);
}

#[test]
fn poller_advances_offset() {
    let mock = Arc::new(MockTelegram::new());
    mock.push_updates(Ok(vec![update_n(5), update_n(6)]));
    mock.push_updates(Err(TgError::RetryAfter(500)));
    for _ in 0..5 {
        mock.push_updates(Err(TgError::Network("down".into())));
    }
    mock.push_updates(Ok(vec![update_n(9)]));
    mock.push_updates(Err(TgError::Network("down".into())));
    *mock.updates_exhausted.lock().unwrap() = Some(TgError::Network("end of script".into()));

    // The sleeper records; on the 8th sleep it reports and parks the poller.
    let slept = Arc::new(Mutex::new(Vec::new()));
    let (done_tx, done_rx) = mpsc::channel();
    let rec = Arc::clone(&slept);
    let done_tx = Mutex::new(done_tx);
    let sleeper: Sleeper = Arc::new(move |d| {
        let n = {
            let mut s = rec.lock().unwrap();
            s.push(d);
            s.len()
        };
        if n == 8 {
            done_tx.lock().unwrap().send(()).unwrap();
            loop {
                std::thread::park();
            }
        }
    });
    let (tx, rx) = mpsc::channel();
    let api: Arc<dyn TelegramApi> = mock.clone();
    let _poller = spawn_poller(api, None, tx, sleeper);
    done_rx.recv_timeout(Duration::from_secs(10)).unwrap();

    let forwarded: Vec<i64> = rx
        .try_iter()
        .map(|m| match m {
            CoordinatorMsg::Update(u) => u.update_id,
            other => panic!("unexpected {other:?}"),
        })
        .collect();
    assert_eq!(forwarded, vec![5, 6, 9]);
    assert_eq!(*slept.lock().unwrap(), secs(&[60, 1, 2, 5, 30, 30, 1, 2]));
    let offsets: Vec<Option<i64>> = mock
        .calls()
        .into_iter()
        .map(|c| match c {
            Call::GetUpdates {
                offset,
                timeout_secs: 30,
            } => offset,
            other => panic!("unexpected {other:?}"),
        })
        .collect();
    let mut want = vec![None];
    want.extend([Some(7); 7]);
    want.extend([Some(10); 2]);
    assert_eq!(offsets, want);

    // The poller stops once the coordinator is gone.
    let mock = Arc::new(MockTelegram::new());
    mock.push_updates(Ok(vec![update_n(1)]));
    let (tx, rx) = mpsc::channel();
    drop(rx);
    let (sleeper, _) = recording_sleeper();
    spawn_poller(mock, Some(1), tx, sleeper).join().unwrap();
}

#[test]
fn run_coordinator_exits_when_inputs_close() {
    let sink = RecordingSink::default();
    let queue = OutboundQueue::new();
    let coord = Coordinator::new(
        BridgeSettings {
            allowed_user_id: USER,
            mode: Mode::Approve,
            notify_lock_events: false,
        },
        sink,
        queue.clone(),
    );
    let (tx, rx) = mpsc::channel();
    let t = std::thread::spawn(move || run_coordinator(coord, rx));
    tx.send(CoordinatorMsg::Engine(EngineEvent::Requested {
        approval: sample_view(),
    }))
    .unwrap();
    drop(tx);
    t.join().unwrap();
    assert_eq!(queue.len(), 1);
}

// ---------------------------------------------------------------------------
// T2.8: `pvault-tg check` and `pvault-tg run`.
// ---------------------------------------------------------------------------

/// Runs the binary with `args`, stdin closed and no token in the
/// environment; returns `(exit code, stdout, stderr)`.
fn run_bin(args: &[&std::ffi::OsStr], home: &Path) -> (Option<i32>, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_pvault-tg"))
        .args(args)
        .env_remove("PVAULT_TG_BOT_TOKEN")
        .env_remove("PVAULT_APPROVER_KEY_PASSWORD")
        .env("HOME", home)
        .env("PVAULT_HOME", home.join("pv"))
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    (
        out.status.code(),
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

/// `pvault-tg init` into `<tmp>/pvault-tg`; returns the config path.
fn init_config(tmp: &Path) -> std::path::PathBuf {
    let config = tmp.join("pvault-tg").join("config.toml");
    let (code, _, stderr) = run_bin(
        &[
            "init".as_ref(),
            "--user-id".as_ref(),
            "42".as_ref(),
            "--config".as_ref(),
            config.as_os_str(),
        ],
        tmp,
    );
    assert_eq!(code, Some(0), "{stderr}");
    config
}

#[test]
fn check_fails_cleanly_on_bad_config_modes() {
    let tmp = tempfile::tempdir().unwrap();
    let config = init_config(tmp.path());
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o644)).unwrap();
    let (code, stdout, stderr) = run_bin(
        &["check".as_ref(), "--config".as_ref(), config.as_os_str()],
        tmp.path(),
    );
    assert_eq!(code, Some(1), "stdout: {stdout}\nstderr: {stderr}");
    let first = stdout.lines().next().unwrap_or_default();
    assert!(first.starts_with("FAIL config: "), "{stdout}");
    assert!(first.contains(&config.display().to_string()), "{stdout}");
    // Nothing past the config was attempted.
    assert_eq!(stdout.lines().count(), 1, "{stdout}");
    assert!(!stdout.contains("telegram"), "{stdout}");

    // A missing config fails the same way.
    let missing = tmp.path().join("nope.toml");
    let (code, stdout, _) = run_bin(
        &["check".as_ref(), "--config".as_ref(), missing.as_os_str()],
        tmp.path(),
    );
    assert_eq!(code, Some(1));
    assert!(stdout.starts_with("FAIL config: "), "{stdout}");
}

#[test]
fn run_refuses_missing_token_source() {
    let tmp = tempfile::tempdir().unwrap();
    let config = init_config(tmp.path());
    // Drop `bot_token_file`; the file stays 0600.
    let text: String = std::fs::read_to_string(&config)
        .unwrap()
        .lines()
        .filter(|l| !l.starts_with("bot_token_file"))
        .map(|l| format!("{l}\n"))
        .collect();
    std::fs::write(&config, text).unwrap();
    assert_eq!(mode_of(&config), 0o600);

    let (code, stdout, stderr) = run_bin(
        &["run".as_ref(), "--config".as_ref(), config.as_os_str()],
        tmp.path(),
    );
    assert_eq!(code, Some(1), "stdout: {stdout}\nstderr: {stderr}");
    assert!(stderr.contains("usage:"), "{stderr}");
    assert!(stderr.contains("no bot token source"), "{stderr}");
    assert!(stdout.is_empty(), "{stdout}");

    // `check` reports the same problem on its `bot_token` line.
    let (code, stdout, _) = run_bin(
        &["check".as_ref(), "--config".as_ref(), config.as_os_str()],
        tmp.path(),
    );
    assert_eq!(code, Some(1));
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines[0], "ok config", "{stdout}");
    assert!(lines[1].starts_with("FAIL bot_token: "), "{stdout}");
}
