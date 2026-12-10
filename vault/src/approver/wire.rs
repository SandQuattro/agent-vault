//! Approver wire format: signing contexts, signed-message layouts and the canonical
//! `ApprovalView` digest shared by the daemon and every approver client.
//!
//! All approver signatures are FIPS 204 ML-DSA-87 with one of the domain contexts below; the
//! policy-signing context is never reused. The daemon and every client call these functions so
//! the signed bytes are identical on both sides.

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;

use crate::daemon::approval::{APPROVAL_ID_LEN, CROCKFORD_ALPHABET};
use crate::ipc::proto::ApprovalView;
use crate::{ErrorCode, PvError, PvResult};

/// ML-DSA context for the approver challenge-response handshake.
pub const APPROVER_AUTH_CTX: &str = "pentimento.app.agent-vault.approver-auth.v1";
/// Prefix of the signed approver authentication message.
pub const APPROVER_AUTH_PREFIX: &[u8] = b"PNAVA\x01";
/// ML-DSA context for a signed approve/deny decision.
pub const APPROVAL_DECISION_CTX: &str = "pentimento.app.agent-vault.approval-decision.v1";
/// Prefix of the signed approval decision message.
pub const APPROVAL_DECISION_PREFIX: &[u8] = b"PNAVD\x01";
/// BLAKE3 `derive_key` context for the canonical approval view digest.
pub const APPROVAL_VIEW_CTX: &str = "pentimento.app.agent-vault.approval-view.v1";
/// Prefix of the canonical approval view encoding.
pub const APPROVAL_VIEW_PREFIX: &[u8] = b"PNAVV\x01";

/// Length of the server and client handshake nonces.
pub const NONCE_LEN: usize = 32;
/// Length of an ML-DSA-87 signature.
pub const ML_DSA_87_SIG_LEN: usize = 4627;
/// Length of a padded standard-Base64 ML-DSA-87 signature.
pub const ML_DSA_87_SIG_B64_LEN: usize = 6172;

const MAX_APPROVER_NAME_LEN: usize = 64;

/// Builds the signed authentication message:
/// `PREFIX || name || 0x00 || nonce_s || nonce_c`.
#[must_use]
pub fn auth_message(name: &str, nonce_s: &[u8; NONCE_LEN], nonce_c: &[u8; NONCE_LEN]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(APPROVER_AUTH_PREFIX.len() + name.len() + 1 + 2 * NONCE_LEN);
    msg.extend_from_slice(APPROVER_AUTH_PREFIX);
    msg.extend_from_slice(name.as_bytes());
    msg.push(0x00);
    msg.extend_from_slice(nonce_s);
    msg.extend_from_slice(nonce_c);
    msg
}

/// Builds the signed decision message:
/// `PREFIX || id || 0x00 || ("approve"|"deny") || 0x00 || nonce_s || nonce_c || view_digest`.
#[must_use]
pub fn decision_message(
    id: &str,
    approve: bool,
    nonce_s: &[u8; NONCE_LEN],
    nonce_c: &[u8; NONCE_LEN],
    view_digest: &[u8; 32],
) -> Vec<u8> {
    let verdict: &[u8] = if approve { b"approve" } else { b"deny" };
    let mut msg = Vec::with_capacity(
        APPROVAL_DECISION_PREFIX.len() + id.len() + 1 + verdict.len() + 1 + 3 * 32,
    );
    msg.extend_from_slice(APPROVAL_DECISION_PREFIX);
    msg.extend_from_slice(id.as_bytes());
    msg.push(0x00);
    msg.extend_from_slice(verdict);
    msg.push(0x00);
    msg.extend_from_slice(nonce_s);
    msg.extend_from_slice(nonce_c);
    msg.extend_from_slice(view_digest);
    msg
}

/// Canonical encoder for the `PNAVV\x01` view layout.
struct Canonical(Vec<u8>);

impl Canonical {
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }

    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }

    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }

    /// `u32_be(len)`. Views arrive in frames of at most `MAX_FRAME_LEN` bytes, so lengths and
    /// counts always fit; saturating keeps the encoder total instead of panicking.
    fn len(&mut self, n: usize) {
        self.u32(u32::try_from(n).unwrap_or(u32::MAX));
    }

    /// `lp(s) = u32_be(len(s)) || s`.
    fn lp(&mut self, s: &str) {
        self.len(s.len());
        self.0.extend_from_slice(s.as_bytes());
    }

    /// `opt_s(None) = 0x00`, `opt_s(Some(x)) = 0x01 || lp(x)`.
    fn opt_s(&mut self, s: Option<&str>) {
        match s {
            None => self.u8(0x00),
            Some(s) => {
                self.u8(0x01);
                self.lp(s);
            }
        }
    }

    /// `opt_i32(None) = 0x00`, `opt_i32(Some(x)) = 0x01 || i32_be(x)`.
    fn opt_i32(&mut self, v: Option<i32>) {
        match v {
            None => self.u8(0x00),
            Some(v) => {
                self.u8(0x01);
                self.0.extend_from_slice(&v.to_be_bytes());
            }
        }
    }
}

/// Computes the BLAKE3 digest binding a decision to the exact `ApprovalView` the operator saw.
///
/// Fields are encoded in `ApprovalView` declaration order using the `PNAVV\x01` layout. A field
/// added to `ApprovalView` later does not change the digest unless the layout is versioned.
#[must_use]
pub fn approval_view_digest(view: &ApprovalView) -> [u8; 32] {
    let mut c = Canonical(Vec::with_capacity(512));
    c.0.extend_from_slice(APPROVAL_VIEW_PREFIX);
    c.lp(&view.id);
    c.lp(&view.tool);
    c.lp(&view.exec);
    c.len(view.argv.len());
    for arg in &view.argv {
        c.lp(arg);
    }
    c.len(view.env_secrets.len());
    for env in &view.env_secrets {
        c.lp(&env.var);
        c.lp(&env.secret);
    }
    c.lp(&view.cwd);
    c.lp(&view.workspace);
    c.lp(&view.socket);
    c.opt_i32(view.peer.pid);
    c.u32(view.peer.uid);
    c.opt_s(view.peer.exe.as_deref());
    c.lp(&view.matched_rule);
    c.len(view.config_digests.len());
    for cfg in &view.config_digests {
        c.lp(&cfg.path);
        c.opt_s(cfg.digest.as_deref());
        c.u8(u8::from(cfg.changed_since_last_approval));
    }
    c.u64(view.created_unix);
    c.u64(view.deadline_unix);
    blake3::derive_key(APPROVAL_VIEW_CTX, &c.0)
}

/// Returns true if `s` ends with the `escape_display` truncation suffix `…(+<digits> bytes)`.
fn has_truncation_suffix(s: &str) -> bool {
    let Some(rest) = s.strip_suffix(" bytes)") else {
        return false;
    };
    let before_digits = rest.trim_end_matches(|c: char| c.is_ascii_digit());
    before_digits.len() < rest.len() && before_digits.ends_with("…(+")
}

/// Returns true if any display field of `view` was truncated by the daemon's `escape_display`.
///
/// Clients must not offer Approve for a truncated view: the operator would sign details they
/// cannot see in full.
#[must_use]
pub fn is_view_truncated(view: &ApprovalView) -> bool {
    [
        view.tool.as_str(),
        view.exec.as_str(),
        view.cwd.as_str(),
        view.workspace.as_str(),
        view.socket.as_str(),
        view.matched_rule.as_str(),
    ]
    .into_iter()
    .chain(view.argv.iter().map(String::as_str))
    .chain(
        view.env_secrets
            .iter()
            .flat_map(|e| [e.var.as_str(), e.secret.as_str()]),
    )
    .chain(view.peer.exe.as_deref())
    .chain(view.config_digests.iter().map(|c| c.path.as_str()))
    .any(has_truncation_suffix)
}

/// Approver name grammar: `^[a-z0-9][a-z0-9_-]{0,63}$`.
#[must_use]
pub fn is_valid_approver_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    match bytes.split_first() {
        Some((first, rest)) => {
            bytes.len() <= MAX_APPROVER_NAME_LEN
                && (first.is_ascii_lowercase() || first.is_ascii_digit())
                && rest.iter().all(|&b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-'
                })
        }
        None => false,
    }
}

/// Approval id grammar: exactly 8 uppercase Crockford base32 characters.
#[must_use]
pub fn is_valid_approval_id(id: &str) -> bool {
    id.len() == APPROVAL_ID_LEN && id.bytes().all(|b| CROCKFORD_ALPHABET.contains(&b))
}

/// Encodes a signature as padded standard Base64.
#[must_use]
pub fn encode_signature_b64(sig: &[u8]) -> String {
    BASE64_STANDARD.encode(sig)
}

/// Decodes a padded standard-Base64 ML-DSA-87 signature; anything malformed or of the wrong
/// length is [`ErrorCode::AuthFailed`].
pub fn decode_signature_b64(s: &str) -> PvResult<Vec<u8>> {
    let malformed = || PvError::new(ErrorCode::AuthFailed, "malformed approver signature");
    if s.len() != ML_DSA_87_SIG_B64_LEN {
        return Err(malformed());
    }
    let sig = BASE64_STANDARD.decode(s).map_err(|_| malformed())?;
    if sig.len() != ML_DSA_87_SIG_LEN {
        return Err(malformed());
    }
    Ok(sig)
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use pentimento_core::{SigningAlgorithm, SigningSecretKey};

    use super::*;
    use crate::daemon::approval::new_approval_id;
    use crate::ipc::proto::{ApprovalView, ConfigDigestView, EnvSecretRef, PeerView};
    use crate::ErrorCode;

    fn lp(out: &mut Vec<u8>, s: &str) {
        out.extend_from_slice(&u32::try_from(s.len()).unwrap().to_be_bytes());
        out.extend_from_slice(s.as_bytes());
    }

    fn sample_view() -> ApprovalView {
        ApprovalView {
            id: "K7Q2M9XD".into(),
            tool: "gh".into(),
            exec: "/usr/bin/gh".into(),
            argv: vec!["gh".into(), "pr list".into()],
            env_secrets: vec![EnvSecretRef {
                var: "GH_TOKEN".into(),
                secret: "github/main".into(),
            }],
            cwd: "/home/u/repo".into(),
            workspace: "/home/u/repo".into(),
            socket: "default".into(),
            peer: PeerView {
                pid: None,
                uid: 1000,
                exe: Some("/usr/bin/claude".into()),
            },
            matched_rule: "gh.read".into(),
            config_digests: vec![
                ConfigDigestView {
                    path: ".envrc".into(),
                    digest: Some("ab".repeat(32)),
                    changed_since_last_approval: true,
                },
                ConfigDigestView {
                    path: ".mcp.json".into(),
                    digest: None,
                    changed_since_last_approval: false,
                },
            ],
            created_unix: 1_765_000_000,
            deadline_unix: 1_765_000_180,
        }
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn auth_message_layout_vector() {
        let nonce_s = [0x11u8; 32];
        let nonce_c = [0x22u8; 32];
        let mut expected = b"PNAVA\x01ops-laptop\x00".to_vec();
        expected.extend_from_slice(&[0x11; 32]);
        expected.extend_from_slice(&[0x22; 32]);
        assert_eq!(auth_message("ops-laptop", &nonce_s, &nonce_c), expected);
        assert_eq!(expected.len(), 6 + 10 + 1 + 64);
        assert_eq!(APPROVER_AUTH_PREFIX, b"PNAVA\x01");
        assert_eq!(
            APPROVER_AUTH_CTX,
            "pentimento.app.agent-vault.approver-auth.v1"
        );
    }

    #[test]
    fn decision_message_layout_vector() {
        let nonce_s = [0x01u8; 32];
        let nonce_c = [0x02u8; 32];
        let digest = [0x03u8; 32];
        let mut expected = b"PNAVD\x01K7Q2M9XD\x00approve\x00".to_vec();
        expected.extend_from_slice(&[0x01; 32]);
        expected.extend_from_slice(&[0x02; 32]);
        expected.extend_from_slice(&[0x03; 32]);
        assert_eq!(
            decision_message("K7Q2M9XD", true, &nonce_s, &nonce_c, &digest),
            expected
        );

        let mut expected = b"PNAVD\x01K7Q2M9XD\x00deny\x00".to_vec();
        expected.extend_from_slice(&[0x01; 32]);
        expected.extend_from_slice(&[0x02; 32]);
        expected.extend_from_slice(&[0x03; 32]);
        assert_eq!(
            decision_message("K7Q2M9XD", false, &nonce_s, &nonce_c, &digest),
            expected
        );
        assert_eq!(APPROVAL_DECISION_PREFIX, b"PNAVD\x01");
        assert_eq!(
            APPROVAL_DECISION_CTX,
            "pentimento.app.agent-vault.approval-decision.v1"
        );
    }

    #[test]
    fn view_digest_matches_manual_canonical_encoding() {
        let view = sample_view();
        let mut c = b"PNAVV\x01".to_vec();
        lp(&mut c, "K7Q2M9XD");
        lp(&mut c, "gh");
        lp(&mut c, "/usr/bin/gh");
        c.extend_from_slice(&2u32.to_be_bytes());
        lp(&mut c, "gh");
        lp(&mut c, "pr list");
        c.extend_from_slice(&1u32.to_be_bytes());
        lp(&mut c, "GH_TOKEN");
        lp(&mut c, "github/main");
        lp(&mut c, "/home/u/repo");
        lp(&mut c, "/home/u/repo");
        lp(&mut c, "default");
        c.push(0x00); // pid: None
        c.extend_from_slice(&1000u32.to_be_bytes());
        c.push(0x01); // exe: Some
        lp(&mut c, "/usr/bin/claude");
        lp(&mut c, "gh.read");
        c.extend_from_slice(&2u32.to_be_bytes());
        lp(&mut c, ".envrc");
        c.push(0x01);
        lp(&mut c, &"ab".repeat(32));
        c.push(1);
        lp(&mut c, ".mcp.json");
        c.push(0x00);
        c.push(0);
        c.extend_from_slice(&1_765_000_000u64.to_be_bytes());
        c.extend_from_slice(&1_765_000_180u64.to_be_bytes());

        let expected = blake3::derive_key("pentimento.app.agent-vault.approval-view.v1", &c);
        assert_eq!(approval_view_digest(&view), expected);
        assert_eq!(APPROVAL_VIEW_PREFIX, b"PNAVV\x01");
        assert_eq!(
            APPROVAL_VIEW_CTX,
            "pentimento.app.agent-vault.approval-view.v1"
        );

        // `opt_i32(Some)` is `0x01 || i32_be`, including negative values.
        let mut with_pid = view.clone();
        with_pid.peer.pid = Some(-2);
        let mut c2 = b"PNAVV\x01".to_vec();
        lp(&mut c2, "K7Q2M9XD");
        lp(&mut c2, "gh");
        lp(&mut c2, "/usr/bin/gh");
        c2.extend_from_slice(&2u32.to_be_bytes());
        lp(&mut c2, "gh");
        lp(&mut c2, "pr list");
        c2.extend_from_slice(&1u32.to_be_bytes());
        lp(&mut c2, "GH_TOKEN");
        lp(&mut c2, "github/main");
        lp(&mut c2, "/home/u/repo");
        lp(&mut c2, "/home/u/repo");
        lp(&mut c2, "default");
        c2.push(0x01);
        c2.extend_from_slice(&(-2i32).to_be_bytes());
        let pid_tail_start = c.len()
            - (4 + 1 + 4 + "/usr/bin/claude".len())
            - (4 + "gh.read".len())
            - 4
            - (4 + ".envrc".len() + 1 + 4 + 64 + 1)
            - (4 + ".mcp.json".len() + 1 + 1)
            - 16;
        c2.extend_from_slice(&c[pid_tail_start..]);
        assert_eq!(
            approval_view_digest(&with_pid),
            blake3::derive_key(APPROVAL_VIEW_CTX, &c2)
        );
    }

    #[test]
    fn view_digest_pinned_vector() {
        assert_eq!(
            hex(&approval_view_digest(&sample_view())),
            "1a9b3df703843df1741737bc8219ed4b20aa06d591180f8e07fa6fa0d772d210"
        );
    }

    #[test]
    fn view_digest_changes_on_every_field() {
        type Mutation = Box<dyn Fn(&mut ApprovalView)>;
        let mutations: Vec<(&str, Mutation)> = vec![
            ("id", Box::new(|v| v.id = "K7Q2M9XE".into())),
            ("tool", Box::new(|v| v.tool = "gH".into())),
            ("exec", Box::new(|v| v.exec = "/usr/bin/gh2".into())),
            ("argv.push", Box::new(|v| v.argv.push(String::new()))),
            ("argv.pop", Box::new(|v| drop(v.argv.pop()))),
            ("argv[1]", Box::new(|v| v.argv[1] = "pr view".into())),
            (
                "argv.boundary",
                Box::new(|v| v.argv = vec!["ghpr".into(), " list".into()]),
            ),
            (
                "argv.split",
                Box::new(|v| v.argv = vec!["gh".into(), "pr".into(), "list".into()]),
            ),
            (
                "env.var",
                Box::new(|v| v.env_secrets[0].var = "GH_TOKEN2".into()),
            ),
            (
                "env.secret",
                Box::new(|v| v.env_secrets[0].secret = "github/alt".into()),
            ),
            ("env.clear", Box::new(|v| v.env_secrets.clear())),
            (
                "env.boundary",
                Box::new(|v| {
                    v.env_secrets[0].var = "GH_TOKENgithub".into();
                    v.env_secrets[0].secret = "/main".into();
                }),
            ),
            ("cwd", Box::new(|v| v.cwd = "/home/u/other".into())),
            ("workspace", Box::new(|v| v.workspace = "/home/u".into())),
            ("socket", Box::new(|v| v.socket = "work".into())),
            ("peer.pid", Box::new(|v| v.peer.pid = Some(0))),
            ("peer.uid", Box::new(|v| v.peer.uid = 1001)),
            ("peer.exe.none", Box::new(|v| v.peer.exe = None)),
            (
                "peer.exe.empty",
                Box::new(|v| v.peer.exe = Some(String::new())),
            ),
            (
                "peer.exe",
                Box::new(|v| v.peer.exe = Some("/usr/bin/codex".into())),
            ),
            (
                "matched_rule",
                Box::new(|v| v.matched_rule = "gh.write".into()),
            ),
            (
                "config.path",
                Box::new(|v| v.config_digests[0].path = ".envrc.local".into()),
            ),
            (
                "config.digest.value",
                Box::new(|v| v.config_digests[0].digest = Some("cd".repeat(32))),
            ),
            (
                "config.digest.none",
                Box::new(|v| v.config_digests[0].digest = None),
            ),
            (
                "config.digest.some",
                Box::new(|v| v.config_digests[1].digest = Some(String::new())),
            ),
            (
                "config.changed",
                Box::new(|v| v.config_digests[1].changed_since_last_approval = true),
            ),
            ("config.pop", Box::new(|v| drop(v.config_digests.pop()))),
            ("config.reverse", Box::new(|v| v.config_digests.reverse())),
            ("created_unix", Box::new(|v| v.created_unix += 1)),
            ("deadline_unix", Box::new(|v| v.deadline_unix += 1)),
            (
                "times.swap",
                Box::new(|v| std::mem::swap(&mut v.created_unix, &mut v.deadline_unix)),
            ),
        ];

        let base = approval_view_digest(&sample_view());
        let mut seen = HashSet::from([base]);
        for (name, mutate) in &mutations {
            let mut view = sample_view();
            mutate(&mut view);
            assert_ne!(view, sample_view(), "{name} did not mutate the view");
            let digest = approval_view_digest(&view);
            assert_ne!(digest, base, "{name} did not change the digest");
            assert!(seen.insert(digest), "{name} collided with another mutation");
        }
    }

    #[test]
    fn signatures_fail_under_other_context() {
        let sk = SigningSecretKey::from_seed(SigningAlgorithm::MlDsa87, [7u8; 32]);
        let vk = sk.public_key();
        let nonce_s = [0x31u8; 32];
        let nonce_c = [0x32u8; 32];

        let auth = auth_message("ops", &nonce_s, &nonce_c);
        let sig = sk
            .sign(&auth, APPROVER_AUTH_CTX.as_bytes(), &mut getrandom::SysRng)
            .unwrap();
        assert_eq!(sig.len(), ML_DSA_87_SIG_LEN);
        vk.verify(&auth, APPROVER_AUTH_CTX.as_bytes(), &sig)
            .unwrap();
        assert!(vk
            .verify(&auth, APPROVAL_DECISION_CTX.as_bytes(), &sig)
            .is_err());
        assert!(vk
            .verify(&auth, APPROVAL_VIEW_CTX.as_bytes(), &sig)
            .is_err());

        let digest = approval_view_digest(&sample_view());
        let decision = decision_message("K7Q2M9XD", true, &nonce_s, &nonce_c, &digest);
        let sig = sk
            .sign(
                &decision,
                APPROVAL_DECISION_CTX.as_bytes(),
                &mut getrandom::SysRng,
            )
            .unwrap();
        vk.verify(&decision, APPROVAL_DECISION_CTX.as_bytes(), &sig)
            .unwrap();
        assert!(vk
            .verify(&decision, APPROVER_AUTH_CTX.as_bytes(), &sig)
            .is_err());
        // A decision signature never verifies for the opposite decision.
        let deny = decision_message("K7Q2M9XD", false, &nonce_s, &nonce_c, &digest);
        assert!(vk
            .verify(&deny, APPROVAL_DECISION_CTX.as_bytes(), &sig)
            .is_err());
    }

    #[test]
    fn is_view_truncated_detects_suffix_on_every_field() {
        const T: &str = "aaa…(+12 bytes)";
        type Mutation = Box<dyn Fn(&mut ApprovalView)>;
        let mutations: Vec<(&str, Mutation)> = vec![
            ("tool", Box::new(|v| v.tool = T.into())),
            ("exec", Box::new(|v| v.exec = T.into())),
            ("argv[0]", Box::new(|v| v.argv[0] = T.into())),
            ("argv[1]", Box::new(|v| v.argv[1] = T.into())),
            ("env.var", Box::new(|v| v.env_secrets[0].var = T.into())),
            (
                "env.secret",
                Box::new(|v| v.env_secrets[0].secret = T.into()),
            ),
            ("cwd", Box::new(|v| v.cwd = T.into())),
            ("workspace", Box::new(|v| v.workspace = T.into())),
            ("socket", Box::new(|v| v.socket = T.into())),
            ("peer.exe", Box::new(|v| v.peer.exe = Some(T.into()))),
            ("matched_rule", Box::new(|v| v.matched_rule = T.into())),
            (
                "config[0].path",
                Box::new(|v| v.config_digests[0].path = T.into()),
            ),
            (
                "config[1].path",
                Box::new(|v| v.config_digests[1].path = T.into()),
            ),
        ];
        assert!(!is_view_truncated(&sample_view()));
        for (name, mutate) in &mutations {
            let mut view = sample_view();
            mutate(&mut view);
            assert!(is_view_truncated(&view), "{name}");
        }

        // The exact `escape_display` output for an over-long field is detected.
        let mut view = sample_view();
        view.argv[1] = crate::tty::escape_display(&"x".repeat(300));
        assert!(is_view_truncated(&view));
        // Bare suffix and single digit.
        let mut view = sample_view();
        view.tool = "…(+1 bytes)".into();
        assert!(is_view_truncated(&view));
    }

    #[test]
    fn is_view_truncated_ignores_normal_strings() {
        for s in [
            "…(+x bytes)",
            "(+3 bytes)",
            "…(+ bytes)",
            "…(+3 bytes) ",
            "…(+3 bytes).",
            "…(+3 byte)",
            "…(+-3 bytes)",
            "…(3 bytes)",
            "...(+3 bytes)",
            "…(+３ bytes)",
            "…(+3 bytes)x",
            "bytes)",
            "",
            "normal",
            "héllo 世界",
        ] {
            let mut view = sample_view();
            view.tool = s.into();
            view.argv[0] = s.into();
            view.peer.exe = Some(s.into());
            view.config_digests[0].path = s.into();
            assert!(!is_view_truncated(&view), "{s:?}");
        }
        // `id` and digest values are not display fields.
        let mut view = sample_view();
        view.id = "…(+3 bytes)".into();
        view.config_digests[0].digest = Some("…(+3 bytes)".into());
        assert!(!is_view_truncated(&view));
    }

    #[test]
    fn approver_name_grammar() {
        for ok in [
            "a",
            "0",
            "ops",
            "ops-laptop",
            "a_b",
            "9-_",
            &"a".repeat(64),
            &format!("z{}", "-".repeat(63)),
        ] {
            assert!(is_valid_approver_name(ok), "{ok:?}");
        }
        for bad in [
            "",
            "-a",
            "_a",
            "A",
            "opsLaptop",
            "a.b",
            "a b",
            "a/b",
            "a\0",
            "é",
            "a\n",
            &"a".repeat(65),
        ] {
            assert!(!is_valid_approver_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn approval_id_grammar() {
        for ok in ["K7Q2M9XD", "00000000", "ZZZZZZZZ", "0123ABCD"] {
            assert!(is_valid_approval_id(ok), "{ok:?}");
        }
        for _ in 0..32 {
            let id = new_approval_id().unwrap();
            assert!(is_valid_approval_id(&id), "{id}");
        }
        for bad in [
            "",
            "K7Q2M9X",
            "K7Q2M9XDA",
            "k7q2m9xd",
            "K7Q2M9XI",
            "K7Q2M9XL",
            "K7Q2M9XO",
            "K7Q2M9XU",
            "K7Q2M9X-",
            "K7Q2M9X\0",
            "K7Q2M9Xé",
            " K7Q2M9X",
        ] {
            assert!(!is_valid_approval_id(bad), "{bad:?}");
        }
    }

    #[test]
    fn signature_b64_round_trip_and_length() {
        assert_eq!(NONCE_LEN, 32);
        let sig: Vec<u8> = (0..ML_DSA_87_SIG_LEN).map(|i| (i % 251) as u8).collect();
        let b64 = encode_signature_b64(&sig);
        assert_eq!(b64.len(), ML_DSA_87_SIG_B64_LEN);
        assert!(b64.ends_with('='), "standard Base64 keeps padding");
        assert_eq!(decode_signature_b64(&b64).unwrap(), sig);

        // A real ML-DSA-87 signature has exactly the expected length.
        let sk = SigningSecretKey::from_seed(SigningAlgorithm::MlDsa87, [9u8; 32]);
        let real = sk
            .sign(b"m", APPROVER_AUTH_CTX.as_bytes(), &mut getrandom::SysRng)
            .unwrap();
        assert_eq!(encode_signature_b64(&real).len(), ML_DSA_87_SIG_B64_LEN);

        let short = encode_signature_b64(&sig[..ML_DSA_87_SIG_LEN - 1]);
        let long = encode_signature_b64(&[sig.as_slice(), &[0]].concat());
        let unpadded = b64.trim_end_matches('=').to_string();
        let url_safe = b64.replace('+', "-").replace('/', "_");
        let with_newline = format!("{}\n{}", &b64[..64], &b64[64..]);
        let with_space = format!("{b64} ");
        for bad in [
            String::new(),
            short,
            long,
            unpadded,
            with_newline,
            with_space,
            "!!!!".into(),
        ] {
            let err = decode_signature_b64(&bad).unwrap_err();
            assert_eq!(err.code, ErrorCode::AuthFailed, "{bad:?}");
        }
        if url_safe != b64 {
            let err = decode_signature_b64(&url_safe).unwrap_err();
            assert_eq!(err.code, ErrorCode::AuthFailed);
        }
    }
}
