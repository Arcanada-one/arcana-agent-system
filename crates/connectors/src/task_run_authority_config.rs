//! Composition-root configuration for [`TaskRunAuthorityClient`].
//!
//! The run's trusted composition root reads one protected JSON file. That
//! file pins what the run trusts and names the file that holds its
//! instrument:
//!
//! ```json
//! {
//!   "root": "https://auth.example",
//!   "issuer": "https://auth.example",
//!   "audience": "urn:example:task-run-authority",
//!   "verifier_pin": "<RFC 7638 SHA-256 thumbprint of the signing key>",
//!   "subject_id": "incarnation:example:executor:host-1",
//!   "instrument_file": "/absolute/path/to/instrument.jwt"
//! }
//! ```
//!
//! ## Gate-set in force
//!
//! - Both files pass the shared credential-file policy:
//!   - regular, non-symlink files owned by the effective user;
//!   - no group or other access;
//!   - 1 to 4096 bytes.
//! - The JSON has exactly these six string fields:
//!   - an unknown field is refused, so a `kid` or any stray key is refused;
//!   - a missing or empty field is refused;
//!   - there are no defaults.
//! - `issuer` is kept verbatim and is never derived from `root`. The proof's
//!   issuer is compared byte for byte, and a parsed URL would gain a
//!   trailing slash.
//! - `instrument_file` must be an absolute path.
//! - The instrument is read on every load and never cached, because it is
//!   short-lived.
//! - The pinned values are trusted as written; nothing is fetched to fill or
//!   check them at runtime.
//! - Errors carry neither a path nor a value.
//!
//! ## Where the file lives
//!
//! [`locate`] gives one fixed file name and never a free-form path: there is
//! no environment path variable and no flag.
//! - If systemd sets a non-empty, absolute `CREDENTIALS_DIRECTORY`, the file
//!   is `$CREDENTIALS_DIRECTORY/aras-task-run-authority.json`. That is where
//!   `LoadCredential=aras-task-run-authority.json:...` puts it.
//! - Otherwise it is [`DEFAULT_CONFIG_PATH`], under `/etc/arcanada`.
//!
//! ## Where the result goes
//!
//! - `arcana run --work-item` loads this file at its authority step and hands
//!   the client, the trust and the subject to `admit_then`. A load refusal
//!   there is `CONTRACT_AUTHORITY_UNAVAILABLE`; it is never replaced by a
//!   default provider.

use std::fmt;
use std::path::{Path, PathBuf};

use arcana_core::contract_authority::AuthorityTrust;
use secrecy::ExposeSecret;
use serde::Deserialize;
use url::Url;

use crate::credential_file::{self, CredentialFileError};
use crate::task_run_authority::{TaskRunAuthorityClient, TaskRunAuthorityConfigError};

/// Why the composition-root configuration could not be loaded. No variant
/// carries a path, a configured value or a parser message.
#[derive(Debug, thiserror::Error)]
pub enum TaskRunAuthorityLoadError {
    #[error("task-run authority configuration file: {0}")]
    ConfigFile(#[source] CredentialFileError),
    #[error(
        "task-run authority configuration is not the expected JSON object of six non-empty strings"
    )]
    Malformed,
    #[error("task-run authority configuration names a relative instrument file")]
    RelativeInstrumentFile,
    #[error("task-run authority root is not a URL")]
    RootNotUrl,
    #[error("task-run authority instrument file: {0}")]
    InstrumentFile(#[source] CredentialFileError),
    #[error("task-run authority client: {0}")]
    Client(#[source] TaskRunAuthorityConfigError),
}

impl TaskRunAuthorityLoadError {
    /// Stable reason for machine-readable refusals.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::ConfigFile(_) => "TASK_RUN_AUTHORITY_CONFIG_FILE",
            Self::Malformed => "TASK_RUN_AUTHORITY_CONFIG_MALFORMED",
            Self::RelativeInstrumentFile => "TASK_RUN_AUTHORITY_CONFIG_RELATIVE_INSTRUMENT",
            Self::RootNotUrl => "TASK_RUN_AUTHORITY_CONFIG_ROOT",
            Self::InstrumentFile(_) => "TASK_RUN_AUTHORITY_INSTRUMENT_FILE",
            Self::Client(_) => "TASK_RUN_AUTHORITY_CLIENT",
        }
    }
}

/// The one file name the composition root reads.
pub const CONFIG_FILE_NAME: &str = "aras-task-run-authority.json";

/// The host path used when systemd supplies no credentials directory.
pub const DEFAULT_CONFIG_PATH: &str = "/etc/arcanada/aras-task-run-authority.json";

const CREDENTIALS_DIRECTORY: &str = "CREDENTIALS_DIRECTORY";

/// The configuration path for this process; see the module docs.
#[must_use]
pub fn locate() -> PathBuf {
    locate_in(std::env::var_os(CREDENTIALS_DIRECTORY).as_deref())
}

fn locate_in(credentials_directory: Option<&std::ffi::OsStr>) -> PathBuf {
    match credentials_directory.map(Path::new) {
        Some(directory) if directory.is_absolute() => directory.join(CONFIG_FILE_NAME),
        _ => PathBuf::from(DEFAULT_CONFIG_PATH),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigFile {
    root: String,
    issuer: String,
    audience: String,
    verifier_pin: String,
    subject_id: String,
    instrument_file: PathBuf,
}

/// Everything the run needs from the composition root: the client, the
/// same trust it must hand to `admit_then`, and its authenticated subject.
pub struct TaskRunAuthoritySetup {
    pub client: TaskRunAuthorityClient,
    pub trust: AuthorityTrust,
    pub subject_id: String,
}

impl fmt::Debug for TaskRunAuthoritySetup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TaskRunAuthoritySetup")
            .field("client", &self.client)
            .field("issuer", &self.trust.issuer)
            .field("audience", &self.trust.audience)
            .field("verifier_pin", &self.trust.verifier_pin)
            .field("subject_id", &self.subject_id)
            .finish()
    }
}

/// Load the protected composition-root configuration and the instrument it
/// names, and build the client.
///
/// # Errors
/// [`TaskRunAuthorityLoadError`] when either file fails the credential-file
/// policy, the JSON is not exactly the six non-empty strings, the instrument
/// path is relative, or the client refuses the root or trust values.
pub fn load(path: &Path) -> Result<TaskRunAuthoritySetup, TaskRunAuthorityLoadError> {
    let raw = credential_file::read(path).map_err(TaskRunAuthorityLoadError::ConfigFile)?;
    let config: ConfigFile = serde_json::from_str(raw.expose_secret())
        .map_err(|_| TaskRunAuthorityLoadError::Malformed)?;
    let ConfigFile {
        root,
        issuer,
        audience,
        verifier_pin,
        subject_id,
        instrument_file,
    } = config;
    let fields = [&root, &issuer, &audience, &verifier_pin, &subject_id];
    if fields.iter().any(|value| value.trim().is_empty()) || instrument_file.as_os_str().is_empty()
    {
        return Err(TaskRunAuthorityLoadError::Malformed);
    }
    if !instrument_file.is_absolute() {
        return Err(TaskRunAuthorityLoadError::RelativeInstrumentFile);
    }
    let root = Url::parse(&root).map_err(|_| TaskRunAuthorityLoadError::RootNotUrl)?;
    let instrument = credential_file::read(&instrument_file)
        .map_err(TaskRunAuthorityLoadError::InstrumentFile)?;
    let trust = AuthorityTrust {
        issuer,
        audience,
        verifier_pin,
    };
    let client = TaskRunAuthorityClient::new(&root, instrument, &trust)
        .map_err(TaskRunAuthorityLoadError::Client)?;
    Ok(TaskRunAuthoritySetup {
        client,
        trust,
        subject_id,
    })
}

#[cfg(all(test, unix))]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    const INSTRUMENT: &str = "stub-instrument-not-a-real-token";

    fn write(path: &Path, body: &str, mode: u32) {
        std::fs::write(path, body).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn config_json(instrument_file: &Path) -> serde_json::Value {
        serde_json::json!({
            "root": "https://auth.example",
            "issuer": "https://auth.example",
            "audience": "urn:example:task-run-authority",
            "verifier_pin": "stub-pin",
            "subject_id": "incarnation:example:executor:host-1",
            "instrument_file": instrument_file,
        })
    }

    struct Fixture {
        dir: tempfile::TempDir,
        config: PathBuf,
        instrument: PathBuf,
    }

    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.json");
        let instrument = dir.path().join("instrument.jwt");
        write(&instrument, &format!("{INSTRUMENT}\n"), 0o600);
        write(&config, &config_json(&instrument).to_string(), 0o600);
        Fixture {
            dir,
            config,
            instrument,
        }
    }

    fn with_config(
        fx: &Fixture,
        edit: impl FnOnce(&mut serde_json::Map<String, serde_json::Value>),
    ) {
        let mut value = config_json(&fx.instrument);
        edit(value.as_object_mut().unwrap());
        write(&fx.config, &value.to_string(), 0o600);
    }

    #[test]
    fn a_protected_config_loads_with_the_issuer_kept_verbatim() {
        let fx = fixture();
        let setup = load(&fx.config).unwrap();
        assert_eq!(setup.trust.issuer, "https://auth.example");
        assert_eq!(setup.trust.audience, "urn:example:task-run-authority");
        assert_eq!(setup.trust.verifier_pin, "stub-pin");
        assert_eq!(setup.subject_id, "incarnation:example:executor:host-1");
        assert_eq!(
            setup.client.endpoint().as_str(),
            "https://auth.example/api/v1/task-run/authority/verify"
        );
        let debug = format!("{setup:?}");
        assert!(!debug.contains(INSTRUMENT));
        drop(fx.dir);
    }

    #[test]
    fn open_permissions_or_a_symlink_are_refused_for_either_file() {
        let fx = fixture();
        std::fs::set_permissions(&fx.config, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            load(&fx.config).unwrap_err().code(),
            "TASK_RUN_AUTHORITY_CONFIG_FILE"
        );

        let fx = fixture();
        std::fs::set_permissions(&fx.instrument, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert_eq!(
            load(&fx.config).unwrap_err().code(),
            "TASK_RUN_AUTHORITY_INSTRUMENT_FILE"
        );

        let fx = fixture();
        let link = fx.dir.path().join("link.json");
        symlink(&fx.config, &link).unwrap();
        assert!(matches!(
            load(&link).unwrap_err(),
            TaskRunAuthorityLoadError::ConfigFile(CredentialFileError::Type)
        ));

        let fx = fixture();
        let link = fx.dir.path().join("link.jwt");
        symlink(&fx.instrument, &link).unwrap();
        with_config(&fx, |m| {
            m.insert("instrument_file".into(), link.to_str().unwrap().into());
        });
        assert!(matches!(
            load(&fx.config).unwrap_err(),
            TaskRunAuthorityLoadError::InstrumentFile(CredentialFileError::Type)
        ));

        let fx = fixture();
        std::fs::remove_file(&fx.instrument).unwrap();
        assert!(matches!(
            load(&fx.config).unwrap_err(),
            TaskRunAuthorityLoadError::InstrumentFile(CredentialFileError::Missing)
        ));
    }

    #[test]
    fn unknown_missing_empty_or_mistyped_fields_are_malformed() {
        let cases: [fn(&mut serde_json::Map<String, serde_json::Value>); 6] = [
            |m| {
                m.insert("kid".into(), "stub-kid".into());
            },
            |m| {
                m.remove("verifier_pin");
            },
            |m| {
                m.remove("subject_id");
            },
            |m| {
                m.insert("subject_id".into(), "  ".into());
            },
            |m| {
                m.insert("issuer".into(), "".into());
            },
            |m| {
                m.insert("audience".into(), serde_json::Value::Null);
            },
        ];
        for edit in cases {
            let fx = fixture();
            with_config(&fx, edit);
            assert_eq!(
                load(&fx.config).unwrap_err().code(),
                "TASK_RUN_AUTHORITY_CONFIG_MALFORMED"
            );
        }
        let fx = fixture();
        write(&fx.config, "not json", 0o600);
        assert_eq!(
            load(&fx.config).unwrap_err().code(),
            "TASK_RUN_AUTHORITY_CONFIG_MALFORMED"
        );
    }

    #[test]
    fn a_relative_instrument_path_or_a_bad_root_is_refused() {
        let fx = fixture();
        with_config(&fx, |m| {
            m.insert("instrument_file".into(), "instrument.jwt".into());
        });
        assert_eq!(
            load(&fx.config).unwrap_err().code(),
            "TASK_RUN_AUTHORITY_CONFIG_RELATIVE_INSTRUMENT"
        );

        let fx = fixture();
        with_config(&fx, |m| {
            m.insert("root".into(), "auth.example".into());
        });
        assert_eq!(
            load(&fx.config).unwrap_err().code(),
            "TASK_RUN_AUTHORITY_CONFIG_ROOT"
        );

        let fx = fixture();
        with_config(&fx, |m| {
            m.insert("root".into(), "http://auth.example".into());
        });
        assert!(matches!(
            load(&fx.config).unwrap_err(),
            TaskRunAuthorityLoadError::Client(TaskRunAuthorityConfigError::InsecureRoot)
        ));
    }

    #[test]
    fn the_path_is_the_credentials_directory_or_the_fixed_default() {
        use std::ffi::OsStr;
        assert_eq!(
            locate_in(Some(OsStr::new("/run/credentials/aras.service"))),
            Path::new("/run/credentials/aras.service/aras-task-run-authority.json")
        );
        for unusable in [None, Some(""), Some("relative/dir"), Some("./x")] {
            assert_eq!(
                locate_in(unusable.map(OsStr::new)),
                Path::new("/etc/arcanada/aras-task-run-authority.json")
            );
        }
        assert_eq!(
            Path::new(DEFAULT_CONFIG_PATH).file_name(),
            Some(OsStr::new(CONFIG_FILE_NAME))
        );
    }

    #[test]
    fn errors_name_neither_a_path_nor_a_value() {
        let fx = fixture();
        with_config(&fx, |m| {
            m.insert("kid".into(), "stub-kid".into());
        });
        let malformed = load(&fx.config).unwrap_err();
        std::fs::remove_file(&fx.instrument).unwrap();
        with_config(&fx, |_| {});
        let missing = load(&fx.config).unwrap_err();
        for error in [malformed, missing] {
            let shown = format!("{error} {error:?}");
            for secret in [
                fx.dir.path().to_str().unwrap(),
                "stub-kid",
                "stub-pin",
                "auth.example",
                INSTRUMENT,
            ] {
                assert!(!shown.contains(secret), "{shown}");
            }
        }
    }
}
