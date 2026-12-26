//! Dependency-seam re-exports and tool-layer specializations.
//!
//! Built-in tools delegate side effects (`SubprocessSeam`, `FsSeam`, `EnvSeam`,
//! `ClockSeam`) through these traits so production code routes subprocesses
//! exclusively through `arcana-execution-boundary` while behavioral contract
//! tests run offline without spawning shells.

use std::sync::Arc;

pub use arcana_core::seams::{
    ClockSeam, EnvSeam, FsMetadata, FsSeam, SeamError, SubprocessOutput, SubprocessRequest,
    SubprocessSeam, SubprocessTermination, SystemClock, SystemEnv, SystemFs, SystemSeams,
    SystemSubprocess,
};

#[cfg(feature = "test-seams")]
pub use arcana_core::seams::{TestClock, TestEnv, TestFs, TestSeams, TestSubprocess};

/// Whether the opt-in `test-seams` Cargo feature is enabled in `arcana-tools`.
pub const TEST_SEAMS_FEATURE_ENABLED: bool = cfg!(feature = "test-seams");

/// Focused seam bundle consumed by built-in tool implementations.
#[derive(Debug, Clone)]
pub struct ToolSeams {
    clock: Arc<dyn ClockSeam>,
    env: Arc<dyn EnvSeam>,
    fs: Arc<dyn FsSeam>,
    subprocess: Arc<dyn SubprocessSeam>,
}

impl Default for ToolSeams {
    fn default() -> Self {
        Self::system()
    }
}

impl ToolSeams {
    /// Construct production tool seams backed by [`SystemSeams`].
    #[must_use]
    pub fn system() -> Self {
        Self::from_system(&SystemSeams::new())
    }

    /// Project tool-relevant seams from a workspace [`SystemSeams`] bundle.
    #[must_use]
    pub fn from_system(seams: &SystemSeams) -> Self {
        Self {
            clock: seams.clock_arc(),
            env: seams.env_arc(),
            fs: seams.fs_arc(),
            subprocess: seams.subprocess_arc(),
        }
    }

    /// Replace the subprocess seam.
    #[must_use]
    pub fn with_subprocess(mut self, subprocess: Arc<dyn SubprocessSeam>) -> Self {
        self.subprocess = subprocess;
        self
    }

    /// Replace the filesystem seam.
    #[must_use]
    pub fn with_fs(mut self, fs: Arc<dyn FsSeam>) -> Self {
        self.fs = fs;
        self
    }

    /// Borrow the clock seam.
    #[must_use]
    pub fn clock(&self) -> &dyn ClockSeam {
        self.clock.as_ref()
    }

    /// Borrow the environment seam.
    #[must_use]
    pub fn env(&self) -> &dyn EnvSeam {
        self.env.as_ref()
    }

    /// Borrow the filesystem seam.
    #[must_use]
    pub fn fs(&self) -> &dyn FsSeam {
        self.fs.as_ref()
    }

    /// Borrow the subprocess seam.
    #[must_use]
    pub fn subprocess(&self) -> &dyn SubprocessSeam {
        self.subprocess.as_ref()
    }

    /// Clone the shared subprocess seam handle.
    #[must_use]
    pub fn subprocess_arc(&self) -> Arc<dyn SubprocessSeam> {
        Arc::clone(&self.subprocess)
    }
}
