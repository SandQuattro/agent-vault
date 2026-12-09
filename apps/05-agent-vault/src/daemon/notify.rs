//! Desktop notifications for pending approvals.
//!
//! Notification text is built only from the leading subcommand words of the
//! request (never flags, flag values or environment), every part escaped for
//! display. The notifier runs detached with a minimal environment, null stdio
//! and a reaper thread so the daemon never blocks and never leaks zombies.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::policy::eval::leading_path;
use crate::policy::schema::NotifyMode;
use crate::tty::escape_display;

/// Directories searched (in order) for a notifier binary.
pub const NOTIFY_SEARCH_DIRS: [&str; 4] =
    ["/usr/bin", "/bin", "/usr/local/bin", "/opt/homebrew/bin"];

/// AppleScript run by `osascript`; the text is passed via `argv`, never
/// interpolated into the script source.
pub const OSASCRIPT_SCRIPT: &str =
    "on run argv\ndisplay notification (item 1 of argv) with title \"pvault\"\nend run";

/// Which notifier binary was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotifierKind {
    NotifySend,
    Osascript,
}

/// Maximum length, in chars, of the subcommand part of a notification.
const SUBCOMMAND_MAX_CHARS: usize = 60;

/// Daemon environment variables passed to the notifier (display/session bus only).
const NOTIFY_ENV_KEEP: [&str; 4] = [
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "DBUS_SESSION_BUS_ADDRESS",
    "XDG_RUNTIME_DIR",
];

/// Builds the notification body for approval `id` of `tool argv…`.
///
/// Only [`leading_path`] tokens (those before the first `-`-prefixed token)
/// are shown, each escaped, joined by spaces and truncated to 60 chars.
pub fn notification_text(id: &str, tool: &str, argv: &[String]) -> String {
    let joined = leading_path(argv)
        .into_iter()
        .map(escape_display)
        .collect::<Vec<_>>()
        .join(" ");
    let sub = truncate_chars(&joined, SUBCOMMAND_MAX_CHARS);
    let id = escape_display(id);
    let tool = escape_display(tool);
    if sub.is_empty() {
        format!("pvault: approval needed {id} \u{2014} {tool}")
    } else {
        format!("pvault: approval needed {id} \u{2014} {tool} {sub}")
    }
}

/// Truncates `s` to at most `max` chars, ending in `…` when shortened.
fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
    out.push('\u{2026}');
    out
}

/// Finds the notifier for `mode` in `dirs` (first executable regular file wins).
///
/// `Auto` means `notify-send` on Linux and `osascript` on macOS.
pub fn find_notifier_in(mode: NotifyMode, dirs: &[&Path]) -> Option<(PathBuf, NotifierKind)> {
    let kind = match mode {
        NotifyMode::Off => return None,
        NotifyMode::NotifySend => NotifierKind::NotifySend,
        NotifyMode::Osascript => NotifierKind::Osascript,
        NotifyMode::Auto => auto_kind(),
    };
    let name = match kind {
        NotifierKind::NotifySend => "notify-send",
        NotifierKind::Osascript => "osascript",
    };
    dirs.iter()
        .map(|d| d.join(name))
        .find(|p| is_executable_file(p))
        .map(|p| (p, kind))
}

#[cfg(target_os = "macos")]
fn auto_kind() -> NotifierKind {
    NotifierKind::Osascript
}

#[cfg(not(target_os = "macos"))]
fn auto_kind() -> NotifierKind {
    NotifierKind::NotifySend
}

fn is_executable_file(p: &Path) -> bool {
    std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

/// Shows `text` as a desktop notification; never blocks, errors ignored.
///
/// The notifier gets a cleared environment except the display/session-bus
/// variables, null stdio, and is reaped by a detached thread.
pub fn notify(mode: NotifyMode, text: &str) {
    if mode == NotifyMode::Off {
        return;
    }
    let dirs: Vec<&Path> = NOTIFY_SEARCH_DIRS.iter().map(Path::new).collect();
    let Some((path, kind)) = find_notifier_in(mode, &dirs) else {
        return;
    };
    let mut cmd = Command::new(&path);
    cmd.args(match kind {
        NotifierKind::NotifySend => notify_send_args(text),
        NotifierKind::Osascript => osascript_args(text),
    });
    cmd.env_clear();
    for key in NOTIFY_ENV_KEEP {
        if let Some(v) = std::env::var_os(key) {
            cmd.env(key, v);
        }
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Ok(mut child) = cmd.spawn() {
        let _ = std::thread::Builder::new()
            .name("pvault-notify-reap".into())
            .spawn(move || {
                let _ = child.wait();
            });
    }
}

/// `osascript` argv: the text is `item 1 of argv`, never script source.
fn osascript_args(text: &str) -> Vec<String> {
    vec![
        "-e".to_string(),
        OSASCRIPT_SCRIPT.to_string(),
        text.to_string(),
    ]
}

/// `notify-send` argv: fixed summary, text as body.
fn notify_send_args(text: &str) -> Vec<String> {
    vec!["pvault".to_string(), text.to_string()]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn text_never_contains_flags_values_or_env() {
        let argv = args(&[
            "pr",
            "merge",
            "--token=xyz",
            "--auth",
            "s3cr3t",
            "GH_TOKEN=ghp_leak",
            "AWS_SECRET_ACCESS_KEY=abc",
        ]);
        let t = notification_text("ABCD1234", "gh", &argv);
        assert_eq!(t, "pvault: approval needed ABCD1234 \u{2014} gh pr merge");
        for bad in [
            "--token", "xyz", "--auth", "s3cr3t", "GH_TOKEN", "ghp_leak", "AWS_", "abc",
        ] {
            assert!(!t.contains(bad), "{bad} leaked into {t:?}");
        }

        // Option-led argv: empty subcommand, no trailing space.
        let t = notification_text("ID1", "psql", &args(&["-c", "select 1", "PGPASSWORD=x"]));
        assert_eq!(t, "pvault: approval needed ID1 \u{2014} psql");
    }

    #[test]
    fn text_truncates_to_60_and_escapes() {
        let long: Vec<String> = (0..30).map(|i| format!("word{i}")).collect();
        let t = notification_text("ID", "tool", &long);
        let prefix = "pvault: approval needed ID \u{2014} tool ";
        assert!(t.starts_with(prefix), "{t:?}");
        let sub = &t[prefix.len()..];
        assert_eq!(sub.chars().count(), 60);
        assert!(sub.ends_with('\u{2026}'));
        assert!(sub.starts_with("word0 word1 "));

        // Multibyte input truncates on char boundaries.
        let wide = args(&[&"é".repeat(100)]);
        let t = notification_text("ID", "tool", &wide);
        let sub = &t[prefix.len()..];
        assert_eq!(sub.chars().count(), 60);
        assert!(sub.ends_with('\u{2026}'));

        // Exactly 60 chars: no ellipsis.
        let exact = args(&[&"a".repeat(60)]);
        let t = notification_text("ID", "tool", &exact);
        assert_eq!(&t[prefix.len()..], "a".repeat(60));

        // Escaping of id, tool and tokens.
        let t = notification_text("I\x1bD", "to\nol", &args(&["sub\u{202e}cmd", "x\x07"]));
        assert!(
            !t.chars().any(|c| c.is_control() || c == '\u{202e}'),
            "{t:?}"
        );
        assert!(t.contains("I\\x1bD"), "{t:?}");
        assert!(t.contains("to\\x0aol"), "{t:?}");
        assert!(t.contains("sub\\u{202e}cmd x\\x07"), "{t:?}");
    }

    #[test]
    fn missing_notifier_is_none() {
        let empty = tempfile::tempdir().unwrap();
        let p: &Path = empty.path();
        for mode in [
            NotifyMode::Auto,
            NotifyMode::NotifySend,
            NotifyMode::Osascript,
            NotifyMode::Off,
        ] {
            assert_eq!(find_notifier_in(mode, &[p]), None, "{mode:?}");
        }

        // Non-executable file and a directory of the right name are skipped.
        let d = tempfile::tempdir().unwrap();
        let ns = d.path().join("notify-send");
        std::fs::write(&ns, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&ns, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::create_dir(d.path().join("osascript")).unwrap();
        assert_eq!(find_notifier_in(NotifyMode::NotifySend, &[d.path()]), None);
        assert_eq!(find_notifier_in(NotifyMode::Osascript, &[d.path()]), None);

        // Executable found, in search order; Off never finds anything.
        std::fs::set_permissions(&ns, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            find_notifier_in(NotifyMode::NotifySend, &[p, d.path()]),
            Some((ns.clone(), NotifierKind::NotifySend))
        );
        assert_eq!(find_notifier_in(NotifyMode::Off, &[d.path()]), None);
        #[cfg(target_os = "linux")]
        assert_eq!(
            find_notifier_in(NotifyMode::Auto, &[d.path()]),
            Some((ns, NotifierKind::NotifySend))
        );

        // notify() with nothing usable returns promptly and silently.
        notify(NotifyMode::Off, "x");
    }

    #[test]
    fn osascript_script_uses_on_run_argv() {
        assert!(OSASCRIPT_SCRIPT.starts_with("on run argv\n"));
        assert!(OSASCRIPT_SCRIPT.contains("(item 1 of argv)"));
        assert!(OSASCRIPT_SCRIPT.ends_with("end run"));
        assert_eq!(
            osascript_args("evil\" & do shell script \"id"),
            vec![
                "-e".to_string(),
                OSASCRIPT_SCRIPT.to_string(),
                "evil\" & do shell script \"id".to_string(),
            ]
        );
        assert_eq!(
            notify_send_args("hi"),
            vec!["pvault".to_string(), "hi".to_string()]
        );
    }
}
