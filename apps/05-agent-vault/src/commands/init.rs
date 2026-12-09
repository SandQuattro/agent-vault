//! `pvault init`: creates a fresh vault, its public artifacts and the
//! `bin/pvault` / `bin/pvaultd` multi-call symlinks.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use pentimento_core::crypto::keyfile::encode_public_key_armored;
use pentimento_core::crypto::pqc::{ek_fingerprint, ml_kem_1024_keygen};
use pentimento_core::{
    encode_signing_public_key_armored, format_fingerprint, SigningAlgorithm, SigningSecretKey,
};
use zeroize::Zeroizing;

use crate::cli::InitArgs;
use crate::paths::PvPaths;
use crate::policy::sign::{pair_digest, sign_policy, PolicyScope};
use crate::vault::format::{derive_root, seal_full, KdfId};
use crate::vault::store::{VaultBody, SCOPE_GLOBAL};
use crate::{fs_io, now_unix, random_array, tty, ErrorCode, PvError, PvResult};

/// The signed `policy.toml` written by `init` (no tools, default settings).
pub const INITIAL_POLICY: &str = "schema = 1\nversion = 1\n\n[settings]\n";

/// Basenames `ensure_symlink` may replace in `bin/`.
const OWN_BASENAMES: &[&str] = &["pentimento-agent-vault", "pvault", "pvaultd"];

/// What `init` created.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitReport {
    pub vault_path: PathBuf,
    pub ek_fingerprint: String,
    pub signer_fingerprint: String,
}

fn ensure_no_vault(paths: &PvPaths) -> PvResult<()> {
    let vault = paths.vault_pv();
    if vault.symlink_metadata().is_ok() {
        return Err(PvError::new(
            ErrorCode::VaultExists,
            format!("{} already exists", vault.display()),
        ));
    }
    Ok(())
}

/// Creates a new vault under `paths` sealed with `password`.
///
/// `exe` is the multi-call binary the `bin/pvault` and `bin/pvaultd`
/// symlinks point to (canonicalized first). Refuses with
/// [`ErrorCode::VaultExists`] if anything (even a dangling symlink) is at
/// `vault.pv`, and with [`ErrorCode::WeakPassword`] if the password fails the
/// strength policy and `weak_password` is not set.
pub fn init_vault(
    paths: &PvPaths,
    password: &str,
    kdf: KdfId,
    weak_password: bool,
    exe: &Path,
) -> PvResult<InitReport> {
    ensure_no_vault(paths)?;
    let strength = tty::validate_password_strength(password, weak_password)?;
    let canon_exe = std::fs::canonicalize(exe).map_err(|e| {
        PvError::new(
            ErrorCode::IoError,
            format!("cannot resolve executable {}: {e}", exe.display()),
        )
    })?;
    paths.ensure_layout()?;

    let salt: [u8; 16] = random_array()?;
    let (ek, dk) = ml_kem_1024_keygen(&mut getrandom::SysRng)?;
    let signer_seed = Zeroizing::new(random_array::<32>()?);
    let audit_mac_key = Zeroizing::new(random_array::<32>()?);
    let mut body = VaultBody::new(*signer_seed, *audit_mac_key, strength.weak, now_unix());
    drop(audit_mac_key);
    let signing_key = SigningSecretKey::from_seed(SigningAlgorithm::MlDsa87, *signer_seed);
    drop(signer_seed);
    let signing_pk = signing_key.public_key();
    // The initial global policy, signed and pinned (counter `global` = 1)
    // before the body is sealed.
    let policy_sig = sign_policy(
        &signing_key,
        &PolicyScope::Global,
        INITIAL_POLICY.as_bytes(),
        1,
        &mut getrandom::SysRng,
    )?;
    drop(signing_key);
    body.set_counter(
        SCOPE_GLOBAL,
        1,
        pair_digest(INITIAL_POLICY.as_bytes(), policy_sig.as_bytes()),
    );

    let root = derive_root(password, &salt, kdf)?;
    let sealed = seal_full(
        &root,
        kdf,
        &salt,
        &ek,
        &dk,
        1,
        &body.encode(),
        &mut getrandom::SysRng,
    )?;
    drop(root);
    drop(dk);
    drop(body);

    fs_io::write_atomic(
        &paths.vault_pub(),
        encode_public_key_armored(&ek).as_bytes(),
        0o644,
        false,
    )?;
    fs_io::write_atomic(
        &paths.signer_ppk(),
        encode_signing_public_key_armored(&signing_pk).as_bytes(),
        0o644,
        false,
    )?;
    fs_io::write_atomic(
        &paths.policy_toml(),
        INITIAL_POLICY.as_bytes(),
        0o600,
        false,
    )?;
    fs_io::write_atomic(&paths.policy_sig(), policy_sig.as_bytes(), 0o600, false)?;
    fs_io::write_atomic(&paths.vault_pv(), &sealed, 0o600, false)?;

    let bin = paths.bin_dir();
    fs_io::ensure_symlink(&bin.join("pvault"), &canon_exe, OWN_BASENAMES)?;
    fs_io::ensure_symlink(&bin.join("pvaultd"), &canon_exe, OWN_BASENAMES)?;

    Ok(InitReport {
        vault_path: paths.vault_pv(),
        ek_fingerprint: format_fingerprint(&ek_fingerprint(&ek)),
        signer_fingerprint: format_fingerprint(&signing_pk.fingerprint()),
    })
}

/// `pvault init` entry point: obtains the password (from `--password-stdin`
/// or a confirmed TTY prompt), creates the vault, and prints the C17 report.
pub fn run(paths: &PvPaths, args: &InitArgs) -> PvResult<()> {
    // Refuse before prompting so an existing vault never costs a password entry.
    ensure_no_vault(paths)?;
    let password: Zeroizing<String> = if args.password_stdin {
        tty::STDIN_CLAIMS.claim("password")?;
        let stdin = std::io::stdin();
        let mut lines = tty::read_password_lines(stdin.lock(), 1)?;
        lines
            .pop()
            .ok_or_else(|| PvError::new(ErrorCode::Usage, "expected 1 password line on stdin"))?
    } else {
        tty::prompt_new_password(args.weak_password)?.0
    };
    let exe = std::env::current_exe()?;
    let report = init_vault(paths, &password, args.kdf, args.weak_password, &exe)?;
    drop(password);

    let mut out = std::io::stdout().lock();
    writeln!(out, "vault: {}", report.vault_path.display())?;
    writeln!(out, "vault.pub fingerprint: {}", report.ek_fingerprint)?;
    writeln!(out, "signer fingerprint: {}", report.signer_fingerprint)?;
    out.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use pentimento_core::crypto::keyfile::decode_public_key_armored;
    use pentimento_core::decode_signing_public_key_armored;

    use crate::vault::format::{open_vault, parse_header, read_vault_file};

    const STRONG: &str = "correct horse battery staple 42!";
    const WEAK: &str = "password1234";

    struct Fixture {
        _tmp: tempfile::TempDir,
        paths: PvPaths,
        exe: PathBuf,
    }

    fn fixture() -> Fixture {
        let tmp = tempfile::tempdir().unwrap();
        let paths = PvPaths::new(tmp.path().join("pv"), tmp.path().to_path_buf());
        let exe_dir = tmp.path().join("target");
        fs::create_dir(&exe_dir).unwrap();
        let exe = exe_dir.join("pentimento-agent-vault");
        fs::write(&exe, b"#!/bin/false\n").unwrap();
        Fixture {
            _tmp: tmp,
            paths,
            exe,
        }
    }

    fn init(f: &Fixture, pw: &str, weak: bool) -> PvResult<InitReport> {
        init_vault(&f.paths, pw, KdfId::FastTest, weak, &f.exe)
    }

    fn mode(p: &Path) -> u32 {
        fs::symlink_metadata(p).unwrap().permissions().mode() & 0o7777
    }

    fn open_body(f: &Fixture, pw: &str) -> VaultBody {
        let file = read_vault_file(&f.paths.vault_pv()).unwrap();
        let header = parse_header(&file).unwrap();
        let root = derive_root(pw, &header.salt, header.kdf_id).unwrap();
        let opened = open_vault(&file, root).unwrap();
        VaultBody::decode(&opened.body_plain).unwrap()
    }

    #[test]
    fn init_creates_layout_and_modes() {
        let f = fixture();
        let report = init(&f, STRONG, false).unwrap();
        assert_eq!(report.vault_path, f.paths.vault_pv());
        assert_eq!(mode(&f.paths.vault_pv()), 0o600);
        assert_eq!(mode(&f.paths.vault_pub()), 0o644);
        assert_eq!(mode(&f.paths.signer_ppk()), 0o644);
        for dir in [
            f.paths.home(),
            f.paths.run_dir(),
            f.paths.sockets_dir(),
            f.paths.exec_home_root(),
            f.paths.inbox_dir(),
            f.paths.shims_dir(),
            f.paths.bin_dir(),
        ] {
            assert!(fs::symlink_metadata(&dir).unwrap().is_dir(), "{dir:?}");
            assert_eq!(mode(&dir), 0o700, "{dir:?}");
        }
        let canon = fs::canonicalize(&f.exe).unwrap();
        for name in ["pvault", "pvaultd"] {
            let link = f.paths.bin_dir().join(name);
            assert!(fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink());
            assert_eq!(fs::read_link(&link).unwrap(), canon);
        }
        // Fingerprints are uppercase 8x4 hex groups.
        for fp in [&report.ek_fingerprint, &report.signer_fingerprint] {
            assert_eq!(fp.len(), 39, "{fp}");
            assert!(fp
                .chars()
                .all(|c| c == '-' || c.is_ascii_digit() || c.is_ascii_uppercase()));
        }
    }

    #[test]
    fn init_refuses_existing_vault() {
        let f = fixture();
        init(&f, STRONG, false).unwrap();
        let before = fs::read(f.paths.vault_pv()).unwrap();
        let err = init(&f, STRONG, false).unwrap_err();
        assert_eq!(err.code, ErrorCode::VaultExists);
        assert_eq!(fs::read(f.paths.vault_pv()).unwrap(), before);

        // A dangling symlink at vault.pv also counts as existing.
        let g = fixture();
        fs::create_dir_all(g.paths.home()).unwrap();
        std::os::unix::fs::symlink("/nonexistent/target", g.paths.vault_pv()).unwrap();
        assert_eq!(
            init(&g, STRONG, false).unwrap_err().code,
            ErrorCode::VaultExists
        );
        // `run` refuses before any password prompt (stdin is never claimed).
        let args = InitArgs {
            kdf: KdfId::FastTest,
            weak_password: false,
            password_stdin: false,
        };
        assert_eq!(
            run(&g.paths, &args).unwrap_err().code,
            ErrorCode::VaultExists
        );
    }

    #[test]
    fn init_vault_pub_matches_header_ek() {
        let f = fixture();
        let report = init(&f, STRONG, false).unwrap();
        let armored = fs::read_to_string(f.paths.vault_pub()).unwrap();
        let ek = decode_public_key_armored(&armored).unwrap();
        let file = read_vault_file(&f.paths.vault_pv()).unwrap();
        let header = parse_header(&file).unwrap();
        assert_eq!(header.ek.0, ek.0);
        assert_eq!(header.kdf_id, KdfId::FastTest);
        assert_eq!(header.generation, 1);
        assert_eq!(
            report.ek_fingerprint,
            format_fingerprint(&ek_fingerprint(&ek))
        );
    }

    #[test]
    fn init_signer_ppk_matches_body_seed() {
        let f = fixture();
        let report = init(&f, STRONG, false).unwrap();
        let armored = fs::read_to_string(f.paths.signer_ppk()).unwrap();
        let vk = decode_signing_public_key_armored(&armored).unwrap();
        let body = open_body(&f, STRONG);
        let expected =
            SigningSecretKey::from_seed(SigningAlgorithm::MlDsa87, *body.signer_seed).public_key();
        assert_eq!(vk, expected);
        assert_eq!(
            report.signer_fingerprint,
            format_fingerprint(&vk.fingerprint())
        );
        assert_ne!(*body.signer_seed, [0u8; 32]);
        assert_ne!(*body.audit_mac_key, [0u8; 32]);
        assert_ne!(*body.signer_seed, *body.audit_mac_key);
        assert!(body.secrets.is_empty());
        // Only the initial `global` policy counter.
        assert_eq!(body.counters.len(), 1);
    }

    #[test]
    fn init_writes_signed_empty_policy_and_global_counter() {
        use crate::policy::sign::{pair_digest, verify_policy_pair, PolicyScope};
        use crate::vault::store::SCOPE_GLOBAL;

        let f = fixture();
        init(&f, STRONG, false).unwrap();
        let policy = fs::read(f.paths.policy_toml()).unwrap();
        let sig = fs::read(f.paths.policy_sig()).unwrap();
        assert_eq!(policy, INITIAL_POLICY.as_bytes());
        assert_eq!(policy, b"schema = 1\nversion = 1\n\n[settings]\n");
        assert_eq!(mode(&f.paths.policy_toml()), 0o600);
        assert_eq!(mode(&f.paths.policy_sig()), 0o600);

        let body = open_body(&f, STRONG);
        let vk =
            SigningSecretKey::from_seed(SigningAlgorithm::MlDsa87, *body.signer_seed).public_key();
        assert_eq!(
            verify_policy_pair(&vk, &PolicyScope::Global, &policy, &sig).unwrap(),
            1
        );
        let counter = body.counter(SCOPE_GLOBAL).expect("global counter seeded");
        assert_eq!(counter.version, 1);
        assert_eq!(counter.committed_digest, pair_digest(&policy, &sig));
        // The initial policy parses under the schema.
        let ctx = crate::policy::schema::ValidationContext {
            user_home: f.paths.user_home(),
            pvault_home: f.paths.home(),
        };
        crate::policy::schema::parse_global_policy(&policy, &ctx).unwrap();
    }

    #[test]
    fn init_weak_password_sets_flag_strong_clears() {
        let f = fixture();
        init(&f, WEAK, true).unwrap();
        assert!(open_body(&f, WEAK).weak_password());

        let g = fixture();
        init(&g, STRONG, false).unwrap();
        assert!(!open_body(&g, STRONG).weak_password());

        // A strong password with --weak-password is still recorded as strong.
        let h = fixture();
        init(&h, STRONG, true).unwrap();
        assert!(!open_body(&h, STRONG).weak_password());
    }

    #[test]
    fn init_rejects_weak_without_flag() {
        let f = fixture();
        let err = init(&f, WEAK, false).unwrap_err();
        assert_eq!(err.code, ErrorCode::WeakPassword);
        assert!(f.paths.vault_pv().symlink_metadata().is_err());
        assert!(f.paths.vault_pub().symlink_metadata().is_err());
        assert!(f.paths.signer_ppk().symlink_metadata().is_err());
        // Empty is rejected even with the flag.
        assert_eq!(
            init(&f, "", true).unwrap_err().code,
            ErrorCode::WeakPassword
        );
    }
}
