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

/// Parses Telegram HTML (`b`, `i`, `code` and the four escapes) into text
/// plus entities with UTF-16 offsets, the way the Bot API reports a sent
/// message.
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
                let (open_name, start) = open.pop().expect("unbalanced close tag");
                assert_eq!(open_name, name, "mismatched tag");
                let kind = match name {
                    "b" => "bold",
                    "i" => "italic",
                    "code" => "code",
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
        self.updates
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(Ok(Vec::new()))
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
    // only bold / code / italic entities.
    assert_eq!(msg.text.as_deref(), Some(card.plain_text.as_str()));
    assert_eq!(msg.reply_markup, kb);
    let entities = msg.entities.unwrap();
    assert!(entities
        .iter()
        .all(|e| ["bold", "code", "italic"].contains(&e.kind.as_str())));
    assert!(entities.iter().any(|e| e.kind == "italic"), "(empty) argv");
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
