//! Dependency-seam re-exports and CLI composition helpers.
//!
//! Wires [`SystemSeams`] into CLI runtime call sites (UTC receipt and status
//! timestamps, directive resolution) while keeping `test-seams` excluded from
//! default release builds.

pub use arcana_connectors::seams::{system_seams_with_http, ReqwestHttpSeam};
pub use arcana_core::seams::{
    ClockSeam, EnvSeam, FsMetadata, FsSeam, HttpError, HttpMethod, HttpRequest, HttpResponse,
    HttpSeam, SeamError, SubprocessOutput, SubprocessRequest, SubprocessSeam,
    SubprocessTermination, SystemClock, SystemEnv, SystemFs, SystemSeams, SystemSubprocess,
};
pub use arcana_tools::seams::ToolSeams;

#[cfg(feature = "test-seams")]
pub use arcana_core::seams::{TestClock, TestEnv, TestFs, TestHttp, TestSeams, TestSubprocess};

use arcana_core::permission::{AutoFromEnv, InteractiveDirective};

/// Whether the opt-in `test-seams` Cargo feature is enabled in `arcana-cli`.
///
/// Must stay `false` in the default `arcana` release binary.
pub const TEST_SEAMS_FEATURE_ENABLED: bool = cfg!(feature = "test-seams");

/// CLI-level wrapper over [`SystemSeams`].
#[derive(Debug, Clone)]
pub struct CliSeams {
    inner: SystemSeams,
}

impl Default for CliSeams {
    fn default() -> Self {
        Self::system()
    }
}

impl CliSeams {
    /// Construct production CLI seams backed by [`SystemSeams::new`].
    #[must_use]
    pub fn system() -> Self {
        Self {
            inner: SystemSeams::new(),
        }
    }

    /// Wrap an existing [`SystemSeams`] bundle.
    #[must_use]
    pub const fn from_system(inner: SystemSeams) -> Self {
        Self { inner }
    }

    /// Borrow the clock seam.
    #[must_use]
    pub fn clock(&self) -> &dyn ClockSeam {
        self.inner.clock()
    }

    /// Borrow the environment seam.
    #[must_use]
    pub fn env(&self) -> &dyn EnvSeam {
        self.inner.env()
    }

    /// Borrow the filesystem seam.
    #[must_use]
    pub fn fs(&self) -> &dyn FsSeam {
        self.inner.fs()
    }

    /// Borrow the HTTP seam.
    #[must_use]
    pub fn http(&self) -> &dyn HttpSeam {
        self.inner.http()
    }

    /// Borrow the subprocess seam.
    #[must_use]
    pub fn subprocess(&self) -> &dyn SubprocessSeam {
        self.inner.subprocess()
    }
}

/// Format an RFC 3339 UTC timestamp for CLI receipts and status observations
/// through an injected [`ClockSeam`].
///
/// # Errors
/// Returns [`SeamError::Clock`] if timestamp formatting fails.
pub fn format_receipt_timestamp(clock: &dyn ClockSeam) -> Result<String, SeamError> {
    clock.now_utc_rfc3339()
}

/// Resolve `ARCANA_PERMISSION_AUTO` through an injected [`EnvSeam`] without
/// touching ambient process environment variables.
#[must_use]
pub fn resolve_auto_directive(env: &dyn EnvSeam) -> InteractiveDirective {
    AutoFromEnv::from_env_seam(env).directive()
}
