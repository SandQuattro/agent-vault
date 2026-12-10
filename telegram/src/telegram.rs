//! Telegram Bot API client.
//!
//! [`TelegramApi`] is the narrow surface the bridge uses; [`HttpTelegram`]
//! implements it over HTTPS with `ureq` + `rustls`. Request bodies are built
//! and responses parsed by pure functions so they are testable without a
//! network. No error string ever contains the bot token: everything goes
//! through [`redact_token`].

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use zeroize::Zeroizing;

/// HTTP timeout for `getUpdates` (long poll of up to 30 s plus headroom).
pub const GET_UPDATES_HTTP_TIMEOUT: Duration = Duration::from_secs(45);
/// HTTP timeout for every other Bot API call.
pub const API_HTTP_TIMEOUT: Duration = Duration::from_secs(10);
/// The update kinds the bridge subscribes to.
pub const ALLOWED_UPDATES: [&str; 2] = ["message", "callback_query"];

const API_BASE: &str = "https://api.telegram.org";
/// Upper bound on a Bot API response body.
const MAX_RESPONSE_BYTES: u64 = 8 * 1024 * 1024;

/// A Telegram user.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct User {
    pub id: i64,
    #[serde(default)]
    pub is_bot: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
}

/// A chat; `kind` is Telegram's `type` (`private`, `group`, …).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Chat {
    pub id: i64,
    #[serde(rename = "type")]
    pub kind: String,
}

/// A text entity. Offsets and lengths are in UTF-16 code units; any other
/// field (`url`, `user`, `language`, …) is kept in `extra` so a comparison
/// with the entities recorded at send time sees it.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct MessageEntity {
    #[serde(rename = "type")]
    pub kind: String,
    pub offset: i64,
    pub length: i64,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// One inline keyboard button; fields other than `text` / `callback_data`
/// are kept in `extra`.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct InlineKeyboardButton {
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callback_data: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// An inline keyboard: rows of buttons.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct InlineKeyboardMarkup {
    pub inline_keyboard: Vec<Vec<InlineKeyboardButton>>,
}

/// A message (or the `InaccessibleMessage` subset of one).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub message_id: i64,
    pub chat: Chat,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<User>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entities: Option<Vec<MessageEntity>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_markup: Option<InlineKeyboardMarkup>,
}

/// An inline button tap.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct CallbackQuery {
    pub id: String,
    pub from: User,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<Message>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
}

/// One `getUpdates` item; kinds other than the two subscribed ones parse
/// with both fields `None`.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Update {
    pub update_id: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<Message>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callback_query: Option<CallbackQuery>,
}

/// A Bot API failure. Every string has passed through [`redact_token`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TgError {
    /// HTTP 429: retry after this many seconds (raw; callers clamp it).
    RetryAfter(u64),
    /// `editMessageText`: the message already has this content.
    NotModified,
    /// Transport failure or a non-JSON server error; retryable.
    Network(String),
    /// Any other API error.
    Api { code: i64, description: String },
}

impl fmt::Display for TgError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TgError::RetryAfter(s) => write!(f, "rate limited: retry after {s} s"),
            TgError::NotModified => f.write_str("message is not modified"),
            TgError::Network(m) => write!(f, "network error: {m}"),
            TgError::Api { code, description } => write!(f, "API error {code}: {description}"),
        }
    }
}

impl std::error::Error for TgError {}

/// The Bot API calls the bridge makes.
pub trait TelegramApi: Send + Sync {
    /// `getMe`.
    fn get_me(&self) -> Result<User, TgError>;
    /// `getUpdates` with `allowed_updates = ["message", "callback_query"]`.
    fn get_updates(&self, offset: Option<i64>, timeout_secs: u64) -> Result<Vec<Update>, TgError>;
    /// `sendMessage` with `parse_mode = "HTML"`.
    fn send_message(
        &self,
        chat_id: i64,
        html: &str,
        reply_markup: Option<&InlineKeyboardMarkup>,
    ) -> Result<Message, TgError>;
    /// `editMessageText` with `parse_mode = "HTML"` and no keyboard (which
    /// removes any existing one). "message is not modified" is `Ok(())`.
    fn edit_message_text(&self, chat_id: i64, message_id: i64, html: &str) -> Result<(), TgError>;
    /// `answerCallbackQuery`.
    fn answer_callback_query(&self, callback_query_id: &str, text: &str) -> Result<(), TgError>;
}

fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == ':'
}

/// `<digits>:<token chars>`, the shape of a bot token.
fn looks_like_token(s: &str) -> bool {
    s.split_once(':').is_some_and(|(id, secret)| {
        !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()) && !secret.is_empty()
    })
}

/// Replaces every `bot<token>` URL segment with `bot<redacted>`.
///
/// A segment is `bot` at the start of the string or after a
/// non-alphanumeric character, followed by `<digits>:<chars>`.
#[must_use]
pub fn redact_token(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    let mut prev: Option<char> = None;
    while let Some(pos) = rest.find("bot") {
        let before = &rest[..pos];
        let boundary = before
            .chars()
            .next_back()
            .or(prev)
            .is_none_or(|c| !c.is_ascii_alphanumeric());
        let after = &rest[pos + 3..];
        let tok_len = after
            .find(|c: char| !is_token_char(c))
            .unwrap_or(after.len());
        out.push_str(before);
        if boundary && looks_like_token(&after[..tok_len]) {
            out.push_str("bot<redacted>");
            rest = &after[tok_len..];
        } else {
            out.push_str("bot");
            rest = after;
        }
        prev = Some('t');
    }
    out.push_str(rest);
    out
}

#[derive(Deserialize)]
struct ResponseParameters {
    #[serde(default)]
    retry_after: Option<u64>,
}

#[derive(Deserialize)]
struct Envelope {
    ok: bool,
    #[serde(default)]
    result: Option<Value>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    error_code: Option<i64>,
    #[serde(default)]
    parameters: Option<ResponseParameters>,
}

/// Maps an HTTP status and body to the `result` of a Bot API call.
pub fn parse_response<T: DeserializeOwned>(status: u16, body: &str) -> Result<T, TgError> {
    let env: Envelope = match serde_json::from_str(body) {
        Ok(env) => env,
        Err(_) if status >= 500 || status == 0 => {
            return Err(TgError::Network(format!(
                "HTTP {status} with a non-JSON body"
            )))
        }
        Err(e) => {
            return Err(TgError::Api {
                code: i64::from(status),
                description: redact_token(&format!("malformed response: {e}")),
            })
        }
    };
    if env.ok {
        return serde_json::from_value(env.result.unwrap_or(Value::Null)).map_err(|e| {
            TgError::Api {
                code: i64::from(status),
                description: redact_token(&format!("malformed result: {e}")),
            }
        });
    }
    let code = env.error_code.unwrap_or(i64::from(status));
    let description = redact_token(env.description.as_deref().unwrap_or("unknown error"));
    if code == 429 || status == 429 {
        let secs = env.parameters.and_then(|p| p.retry_after).unwrap_or(1);
        return Err(TgError::RetryAfter(secs));
    }
    if description.contains("message is not modified") {
        return Err(TgError::NotModified);
    }
    Err(TgError::Api { code, description })
}

/// `Ok(())` for success or [`TgError::NotModified`].
pub fn ignore_not_modified<T>(r: Result<T, TgError>) -> Result<(), TgError> {
    match r {
        Ok(_) | Err(TgError::NotModified) => Ok(()),
        Err(e) => Err(e),
    }
}

/// The `sendMessage` body.
#[must_use]
pub fn build_send_message_body(
    chat_id: i64,
    html: &str,
    reply_markup: Option<&InlineKeyboardMarkup>,
) -> Value {
    let mut body = json!({
        "chat_id": chat_id,
        "text": html,
        "parse_mode": "HTML",
        "link_preview_options": {"is_disabled": true},
    });
    if let Some(kb) = reply_markup {
        body["reply_markup"] = json!(kb);
    }
    body
}

/// The `editMessageText` body (no `reply_markup`, so the keyboard goes).
#[must_use]
pub fn build_edit_message_text_body(chat_id: i64, message_id: i64, html: &str) -> Value {
    json!({
        "chat_id": chat_id,
        "message_id": message_id,
        "text": html,
        "parse_mode": "HTML",
        "link_preview_options": {"is_disabled": true},
    })
}

/// The `getUpdates` body.
#[must_use]
pub fn build_get_updates_body(offset: Option<i64>, timeout_secs: u64) -> Value {
    let mut body = json!({
        "timeout": timeout_secs,
        "allowed_updates": ALLOWED_UPDATES,
    });
    if let Some(offset) = offset {
        body["offset"] = json!(offset);
    }
    body
}

/// The `answerCallbackQuery` body.
#[must_use]
pub fn build_answer_callback_body(callback_query_id: &str, text: &str) -> Value {
    json!({"callback_query_id": callback_query_id, "text": text})
}

/// [`TelegramApi`] over HTTPS (`ureq` + `rustls`).
pub struct HttpTelegram {
    token: Zeroizing<String>,
    poll_agent: ureq::Agent,
    api_agent: ureq::Agent,
}

impl fmt::Debug for HttpTelegram {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpTelegram")
            .field("token", &"<redacted>")
            .finish_non_exhaustive()
    }
}

fn agent_with_timeout(timeout: Duration) -> ureq::Agent {
    let config = ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .http_status_as_error(false)
        .user_agent("pvault-tg")
        .build();
    ureq::Agent::new_with_config(config)
}

impl HttpTelegram {
    #[must_use]
    pub fn new(token: Zeroizing<String>) -> Self {
        Self {
            token,
            poll_agent: agent_with_timeout(GET_UPDATES_HTTP_TIMEOUT),
            api_agent: agent_with_timeout(API_HTTP_TIMEOUT),
        }
    }

    /// [`redact_token`], plus removal of the literal token wherever it
    /// appears (defence in depth).
    fn redact(&self, s: &str) -> String {
        let red = redact_token(s);
        if self.token.is_empty() {
            red
        } else {
            red.replace(self.token.as_str(), "<redacted>")
        }
    }

    fn call<T: DeserializeOwned>(
        &self,
        method: &str,
        body: &Value,
        poll: bool,
    ) -> Result<T, TgError> {
        let url = Zeroizing::new(format!("{API_BASE}/bot{}/{method}", self.token.as_str()));
        let agent = if poll {
            &self.poll_agent
        } else {
            &self.api_agent
        };
        let payload = serde_json::to_vec(body).map_err(|e| TgError::Api {
            code: 0,
            description: format!("cannot encode request: {e}"),
        })?;
        let mut resp = agent
            .post(url.as_str())
            .header("Content-Type", "application/json")
            .send(&payload[..])
            .map_err(|e| TgError::Network(self.redact(&e.to_string())))?;
        let status = resp.status().as_u16();
        let text = resp
            .body_mut()
            .with_config()
            .limit(MAX_RESPONSE_BYTES)
            .read_to_string()
            .map_err(|e| TgError::Network(self.redact(&e.to_string())))?;
        parse_response(status, &text).map_err(|e| match e {
            TgError::Network(m) => TgError::Network(self.redact(&m)),
            TgError::Api { code, description } => TgError::Api {
                code,
                description: self.redact(&description),
            },
            other => other,
        })
    }
}

impl TelegramApi for HttpTelegram {
    fn get_me(&self) -> Result<User, TgError> {
        self.call("getMe", &json!({}), false)
    }

    fn get_updates(&self, offset: Option<i64>, timeout_secs: u64) -> Result<Vec<Update>, TgError> {
        self.call(
            "getUpdates",
            &build_get_updates_body(offset, timeout_secs),
            true,
        )
    }

    fn send_message(
        &self,
        chat_id: i64,
        html: &str,
        reply_markup: Option<&InlineKeyboardMarkup>,
    ) -> Result<Message, TgError> {
        self.call(
            "sendMessage",
            &build_send_message_body(chat_id, html, reply_markup),
            false,
        )
    }

    fn edit_message_text(&self, chat_id: i64, message_id: i64, html: &str) -> Result<(), TgError> {
        ignore_not_modified(self.call::<Value>(
            "editMessageText",
            &build_edit_message_text_body(chat_id, message_id, html),
            false,
        ))
    }

    fn answer_callback_query(&self, callback_query_id: &str, text: &str) -> Result<(), TgError> {
        self.call::<Value>(
            "answerCallbackQuery",
            &build_answer_callback_body(callback_query_id, text),
            false,
        )
        .map(drop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn redact_token_removes_token_from_error() {
        let token = "123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw-_x";
        let err = format!(
            "io: Connection refused (os error 111): POST https://api.telegram.org/bot{token}/getUpdates \
             (retry of https://api.telegram.org/bot{token}/getUpdates)"
        );
        let red = redact_token(&err);
        assert!(!red.contains(token), "{red}");
        assert!(!red.contains("AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw"), "{red}");
        assert_eq!(red.matches("/bot<redacted>/getUpdates").count(), 2, "{red}");
        // Text without a token segment is unchanged.
        assert_eq!(redact_token("bottle of bots"), "bottle of bots");
        assert_eq!(redact_token("/bot"), "/bot");
        // A bare token segment at the end of a string is redacted too.
        assert_eq!(
            redact_token(&format!("url=bot{token}")),
            "url=bot<redacted>"
        );
        // Every TgError string has passed through redact_token.
        let e = parse_response::<serde_json::Value>(
            400,
            &json!({"ok": false, "error_code": 400, "description": format!("bad bot{token}/x")})
                .to_string(),
        )
        .unwrap_err();
        assert!(!format!("{e:?} {e}").contains(token));
    }

    #[test]
    fn update_and_message_deserialize_entities_and_markup() {
        let raw = json!([
            {
                "update_id": 1001,
                "callback_query": {
                    "id": "cbq-1",
                    "from": {"id": 42, "is_bot": false, "first_name": "Me", "username": "me"},
                    "chat_instance": "x",
                    "data": "a:K7Q2M9XD",
                    "message": {
                        "message_id": 77,
                        "date": 1,
                        "chat": {"id": 42, "type": "private", "first_name": "Me"},
                        "from": {"id": 9, "is_bot": true, "username": "pvault_bot"},
                        "text": "🔐 pvault approval K7Q2M9XD",
                        "entities": [
                            {"type": "code", "offset": 20, "length": 8},
                            {"type": "text_link", "offset": 0, "length": 2, "url": "https://evil"}
                        ],
                        "reply_markup": {"inline_keyboard": [[
                            {"text": "✅ Approve", "callback_data": "a:K7Q2M9XD"},
                            {"text": "❌ Deny", "callback_data": "d:K7Q2M9XD", "style": "x"}
                        ]]}
                    }
                }
            },
            {
                "update_id": 1002,
                "message": {
                    "message_id": 78,
                    "chat": {"id": 42, "type": "private"},
                    "from": {"id": 42},
                    "text": "/status"
                }
            },
            {"update_id": 1003, "edited_message": {"message_id": 1}}
        ]);
        let updates: Vec<Update> = serde_json::from_value(raw).unwrap();
        assert_eq!(updates.len(), 3);
        let cb = updates[0].callback_query.as_ref().unwrap();
        assert_eq!(cb.id, "cbq-1");
        assert_eq!(cb.from.id, 42);
        assert!(!cb.from.is_bot);
        assert_eq!(cb.from.username.as_deref(), Some("me"));
        assert_eq!(cb.data.as_deref(), Some("a:K7Q2M9XD"));
        let msg = cb.message.as_ref().unwrap();
        assert_eq!(msg.message_id, 77);
        assert_eq!(
            msg.chat,
            Chat {
                id: 42,
                kind: "private".to_owned()
            }
        );
        let ents = msg.entities.as_ref().unwrap();
        assert_eq!(ents[0].kind, "code");
        assert_eq!((ents[0].offset, ents[0].length), (20, 8));
        assert!(ents[0].extra.is_empty());
        assert_eq!(ents[1].kind, "text_link");
        assert_eq!(ents[1].extra.get("url"), Some(&json!("https://evil")));
        let kb = &msg.reply_markup.as_ref().unwrap().inline_keyboard;
        assert_eq!(kb[0][0].text, "✅ Approve");
        assert_eq!(kb[0][0].callback_data.as_deref(), Some("a:K7Q2M9XD"));
        assert_eq!(kb[0][1].extra.get("style"), Some(&json!("x")));

        let m = updates[1].message.as_ref().unwrap();
        assert_eq!(m.text.as_deref(), Some("/status"));
        assert!(!m.from.as_ref().unwrap().is_bot);
        assert_eq!(m.entities, None);
        assert_eq!(m.reply_markup, None);
        assert!(updates[2].message.is_none() && updates[2].callback_query.is_none());

        // Markup round-trips, so a returned keyboard compares equal to the sent one.
        let back: InlineKeyboardMarkup = serde_json::from_value(
            serde_json::to_value(msg.reply_markup.as_ref().unwrap()).unwrap(),
        )
        .unwrap();
        assert_eq!(Some(&back), msg.reply_markup.as_ref());
    }

    #[test]
    fn retry_after_parsed_from_429_body() {
        let body = json!({
            "ok": false,
            "error_code": 429,
            "description": "Too Many Requests: retry after 17",
            "parameters": {"retry_after": 17}
        })
        .to_string();
        assert_eq!(
            parse_response::<serde_json::Value>(429, &body),
            Err(TgError::RetryAfter(17))
        );
        // The raw value is kept; callers clamp it.
        let body = json!({"ok": false, "error_code": 429, "description": "x",
                          "parameters": {"retry_after": 3600}})
        .to_string();
        assert_eq!(
            parse_response::<serde_json::Value>(429, &body),
            Err(TgError::RetryAfter(3600))
        );
        // Success unwraps `result`.
        let body =
            json!({"ok": true, "result": {"id": 5, "is_bot": true, "username": "b"}}).to_string();
        let me: User = parse_response(200, &body).unwrap();
        assert_eq!(me.id, 5);
        // An API error keeps its code and description.
        let body =
            json!({"ok": false, "error_code": 403, "description": "Forbidden: bot was blocked"})
                .to_string();
        assert_eq!(
            parse_response::<User>(403, &body),
            Err(TgError::Api {
                code: 403,
                description: "Forbidden: bot was blocked".to_owned()
            })
        );
        // A non-JSON 5xx body is a transient network error.
        assert!(matches!(
            parse_response::<User>(502, "<html>Bad Gateway</html>"),
            Err(TgError::Network(_))
        ));
    }

    #[test]
    fn not_modified_maps_to_ok_variant() {
        let body = json!({
            "ok": false,
            "error_code": 400,
            "description": "Bad Request: message is not modified: specified new message content and reply markup are exactly the same"
        })
        .to_string();
        let r = parse_response::<serde_json::Value>(400, &body);
        assert_eq!(r, Err(TgError::NotModified));
        assert_eq!(ignore_not_modified(r), Ok(()));
        assert_eq!(ignore_not_modified(Ok(json!(true))), Ok(()));
        let other: Result<(), TgError> = Err(TgError::Api {
            code: 400,
            description: "Bad Request: chat not found".into(),
        });
        assert_eq!(ignore_not_modified(other.clone()), other);
    }

    #[test]
    fn send_message_body_has_html_parse_mode_and_markup() {
        let kb = InlineKeyboardMarkup {
            inline_keyboard: vec![vec![InlineKeyboardButton {
                text: "❌ Deny".to_owned(),
                callback_data: Some("d:K7Q2M9XD".to_owned()),
                extra: Default::default(),
            }]],
        };
        let body = build_send_message_body(42, "<b>x</b> &amp;", Some(&kb));
        assert_eq!(body["chat_id"], json!(42));
        assert_eq!(body["text"], json!("<b>x</b> &amp;"));
        assert_eq!(body["parse_mode"], json!("HTML"));
        assert_eq!(
            body["reply_markup"],
            json!({"inline_keyboard": [[{"text": "❌ Deny", "callback_data": "d:K7Q2M9XD"}]]})
        );
        assert_eq!(body["link_preview_options"], json!({"is_disabled": true}));
        let body = build_send_message_body(42, "t", None);
        assert!(body.get("reply_markup").is_none());

        let edit = build_edit_message_text_body(42, 77, "done");
        assert_eq!(edit["parse_mode"], json!("HTML"));
        assert_eq!(edit["message_id"], json!(77));
        assert!(edit.get("reply_markup").is_none());

        let gu = build_get_updates_body(Some(-1), 0);
        assert_eq!(gu["offset"], json!(-1));
        assert_eq!(gu["timeout"], json!(0));
        assert_eq!(gu["allowed_updates"], json!(["message", "callback_query"]));
        assert!(build_get_updates_body(None, 30).get("offset").is_none());

        let ans = build_answer_callback_body("cbq", "✅ approved");
        assert_eq!(
            ans,
            json!({"callback_query_id": "cbq", "text": "✅ approved"})
        );
    }
}
