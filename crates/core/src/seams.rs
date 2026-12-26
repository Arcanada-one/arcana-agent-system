//! Explicit dependency seams for deterministic offline testing and strict
//! boundary delegation.
//!
//! Every side-effecting dependency (`ClockSeam`, `EnvSeam`, `FsSeam`,
//! `HttpSeam`, `SubprocessSeam`) is modeled as a small, object-safe trait with
//! zero `unsafe`, zero `.unwrap()`, and zero `.expect()`.
//!
//! - [`SystemSeams`] bundles the production implementations: OS monotonic and
//!   UTC clocks, process or [`CleanEnv`]-scoped environment lookups, optional
//!   path-scoped filesystem access, and a [`SystemSubprocess`] adapter that
//!   delegates exclusively to `arcana-execution-boundary`.
//! - `TestSeams` provides deterministic in-memory fakes and is compiled ONLY
//!   under `#[cfg(any(test, feature = "test-seams"))]`, keeping fake doubles
//!   out of the default release binary.

use std::ffi::OsString;
use std::fmt;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use arcana_execution_boundary::CleanEnv;
use async_trait::async_trait;
use thiserror::Error;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

/// Whether the opt-in `test-seams` Cargo feature is enabled in this crate.
///
/// Must stay `false` in default release builds.
pub const TEST_SEAMS_FEATURE_ENABLED: bool = cfg!(feature = "test-seams");

/// Errors returned by dependency seams.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SeamError {
    /// Clock formatting or representation failure.
    #[error("clock error: {0}")]
    Clock(String),
    /// Filesystem I/O failure.
    #[error("filesystem error: {0}")]
    Io(String),
    /// A scoped filesystem operation attempted to escape its configured root.
    #[error("path `{path}` escapes scoped root `{root}`")]
    PathOutsideScope { root: PathBuf, path: PathBuf },
    /// Subprocess execution failure from the execution boundary or fake.
    #[error("subprocess error: {0}")]
    Subprocess(String),
    /// Operation unsupported on the current target platform.
    #[error("unsupported platform: {0}")]
    UnsupportedPlatform(&'static str),
    /// Internal synchronization lock was poisoned.
    #[error("internal seam lock poisoned")]
    LockPoisoned,
}

// ---------------------------------------------------------------------------
// Clock seam
// ---------------------------------------------------------------------------

/// Monotonic and UTC wall-clock seam with injectable asynchronous sleep.
#[async_trait]
pub trait ClockSeam: Send + Sync + fmt::Debug {
    /// Current monotonic instant.
    fn now_instant(&self) -> Instant;

    /// Current UTC wall-clock timestamp.
    fn now_utc(&self) -> OffsetDateTime;

    /// Format the current UTC wall-clock timestamp as RFC 3339.
    ///
    /// # Errors
    /// Returns [`SeamError::Clock`] if formatting fails.
    fn now_utc_rfc3339(&self) -> Result<String, SeamError> {
        self.now_utc()
            .format(&Rfc3339)
            .map_err(|err| SeamError::Clock(err.to_string()))
    }

    /// Wait for `duration`. Production sleeps via `tokio::time::sleep`;
    /// deterministic fakes advance virtual time immediately.
    async fn sleep(&self, duration: Duration);
}

/// Production [`ClockSeam`] delegating to `tokio::time` and `time::OffsetDateTime`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl SystemClock {
    /// Create a production system clock.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

#[async_trait]
impl ClockSeam for SystemClock {
    fn now_instant(&self) -> Instant {
        Instant::now()
    }

    fn now_utc(&self) -> OffsetDateTime {
        OffsetDateTime::now_utc()
    }

    async fn sleep(&self, duration: Duration) {
        if !duration.is_zero() {
            tokio::time::sleep(duration).await;
        }
    }
}

// ---------------------------------------------------------------------------
// Environment seam
// ---------------------------------------------------------------------------

/// Read-only environment lookup seam.
///
/// Missing keys, invalid keys (empty, NUL, or `=`), and non-UTF-8 values MUST
/// fail closed with `None` and MUST NEVER panic.
pub trait EnvSeam: Send + Sync + fmt::Debug {
    /// Look up a UTF-8 environment value by key.
    fn get(&self, key: &str) -> Option<String>;

    /// Look up a raw OS string value by key.
    fn get_os(&self, key: &str) -> Option<OsString> {
        self.get(key).map(OsString::from)
    }
}

/// Convert an OS environment value into UTF-8, failing closed with `None` on
/// non-UTF-8 bytes without panicking.
#[must_use]
pub fn os_value_to_utf8(value: OsString) -> Option<String> {
    value.into_string().ok()
}

fn is_valid_env_key(key: &str) -> bool {
    !key.is_empty() && !key.contains('\0') && !key.contains('=')
}

/// Production [`EnvSeam`] backed either by the real process environment or by
/// an explicit [`CleanEnv`] constructed at the execution boundary.
#[derive(Debug, Clone)]
pub struct SystemEnv {
    mode: SystemEnvMode,
}

#[derive(Debug, Clone)]
enum SystemEnvMode {
    Process,
    Clean(CleanEnv),
}

impl Default for SystemEnv {
    fn default() -> Self {
        Self::process()
    }
}

impl SystemEnv {
    /// Delegate read-only lookups to `std::env::var_os`.
    #[must_use]
    pub const fn process() -> Self {
        Self {
            mode: SystemEnvMode::Process,
        }
    }

    /// Delegate read-only lookups exclusively to a constructed [`CleanEnv`].
    #[must_use]
    pub const fn from_clean_env(clean: CleanEnv) -> Self {
        Self {
            mode: SystemEnvMode::Clean(clean),
        }
    }
}

impl EnvSeam for SystemEnv {
    fn get(&self, key: &str) -> Option<String> {
        self.get_os(key).and_then(os_value_to_utf8)
    }

    fn get_os(&self, key: &str) -> Option<OsString> {
        if !is_valid_env_key(key) {
            return None;
        }
        match &self.mode {
            SystemEnvMode::Process => std::env::var_os(key),
            SystemEnvMode::Clean(clean) => clean
                .vars()
                .find(|(k, _)| *k == key)
                .map(|(_, v)| OsString::from(v)),
        }
    }
}

// ---------------------------------------------------------------------------
// Filesystem seam
// ---------------------------------------------------------------------------

/// Minimal file metadata returned by [`FsSeam::metadata`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsMetadata {
    pub len: u64,
    pub is_file: bool,
    pub is_dir: bool,
    pub readonly: bool,
}

/// Path-scoped read/write/metadata filesystem abstraction.
pub trait FsSeam: Send + Sync + fmt::Debug {
    /// Read a UTF-8 file to string.
    ///
    /// # Errors
    /// Returns [`SeamError`] when the path escapes scope or cannot be read.
    fn read_to_string(&self, path: &Path) -> Result<String, SeamError>;

    /// Read raw file bytes.
    ///
    /// # Errors
    /// Returns [`SeamError`] when the path escapes scope or cannot be read.
    fn read_bytes(&self, path: &Path) -> Result<Vec<u8>, SeamError>;

    /// Write raw bytes to a file, creating parent directories when needed.
    ///
    /// # Errors
    /// Returns [`SeamError`] when the path escapes scope or cannot be written.
    fn write_bytes(&self, path: &Path, content: &[u8]) -> Result<(), SeamError>;

    /// Inspect file metadata.
    ///
    /// # Errors
    /// Returns [`SeamError`] when the path escapes scope or does not exist.
    fn metadata(&self, path: &Path) -> Result<FsMetadata, SeamError>;

    /// Whether the path currently exists within scope.
    fn exists(&self, path: &Path) -> bool {
        self.metadata(path).is_ok()
    }

    /// Resolve the canonical path within scope.
    ///
    /// # Errors
    /// Returns [`SeamError`] when the path escapes scope or cannot be resolved.
    fn canonicalize(&self, path: &Path) -> Result<PathBuf, SeamError>;
}

/// Normalize a path lexically without touching the filesystem.
fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => out.push(prefix.as_os_str()),
            Component::RootDir => out.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(component.as_os_str());
                }
            }
            Component::Normal(part) => out.push(part),
        }
    }
    out
}

/// Production [`FsSeam`] delegating to `std::fs`, optionally confined to `root`.
#[derive(Debug, Default, Clone)]
pub struct SystemFs {
    root: Option<PathBuf>,
}

impl SystemFs {
    /// Unscoped filesystem seam delegating directly to `std::fs`.
    #[must_use]
    pub const fn unscoped() -> Self {
        Self { root: None }
    }

    /// Path-scoped filesystem seam refusing any access outside `root`.
    #[must_use]
    pub fn scoped(root: PathBuf) -> Self {
        Self { root: Some(root) }
    }

    fn resolve_path(&self, path: &Path, must_exist: bool) -> Result<PathBuf, SeamError> {
        let Some(root) = &self.root else {
            return Ok(path.to_path_buf());
        };
        let canonical_root =
            std::fs::canonicalize(root).unwrap_or_else(|_| normalize_lexical(root));
        let candidate = if path.is_absolute() {
            normalize_lexical(path)
        } else {
            normalize_lexical(&canonical_root.join(path))
        };
        if !candidate.starts_with(&canonical_root) {
            return Err(SeamError::PathOutsideScope {
                root: canonical_root,
                path: path.to_path_buf(),
            });
        }
        if must_exist {
            let resolved =
                std::fs::canonicalize(&candidate).map_err(|err| SeamError::Io(err.to_string()))?;
            if !resolved.starts_with(&canonical_root) {
                return Err(SeamError::PathOutsideScope {
                    root: canonical_root,
                    path: path.to_path_buf(),
                });
            }
            return Ok(resolved);
        }
        // For writes where the leaf may not exist yet, verify the deepest
        // existing ancestor also resolves inside canonical_root (blocks symlink escapes).
        let mut ancestor = candidate.as_path();
        while let Some(parent) = ancestor.parent() {
            if parent.exists() {
                let resolved_parent =
                    std::fs::canonicalize(parent).map_err(|err| SeamError::Io(err.to_string()))?;
                if !resolved_parent.starts_with(&canonical_root) {
                    return Err(SeamError::PathOutsideScope {
                        root: canonical_root,
                        path: path.to_path_buf(),
                    });
                }
                break;
            }
            ancestor = parent;
        }
        Ok(candidate)
    }
}

impl FsSeam for SystemFs {
    fn read_to_string(&self, path: &Path) -> Result<String, SeamError> {
        let resolved = self.resolve_path(path, true)?;
        std::fs::read_to_string(resolved).map_err(|err| SeamError::Io(err.to_string()))
    }

    fn read_bytes(&self, path: &Path) -> Result<Vec<u8>, SeamError> {
        let resolved = self.resolve_path(path, true)?;
        std::fs::read(resolved).map_err(|err| SeamError::Io(err.to_string()))
    }

    fn write_bytes(&self, path: &Path, content: &[u8]) -> Result<(), SeamError> {
        let resolved = self.resolve_path(path, false)?;
        if let Some(parent) = resolved.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|err| SeamError::Io(err.to_string()))?;
            }
        }
        std::fs::write(resolved, content).map_err(|err| SeamError::Io(err.to_string()))
    }

    fn metadata(&self, path: &Path) -> Result<FsMetadata, SeamError> {
        let resolved = self.resolve_path(path, true)?;
        let meta = std::fs::metadata(resolved).map_err(|err| SeamError::Io(err.to_string()))?;
        Ok(FsMetadata {
            len: meta.len(),
            is_file: meta.is_file(),
            is_dir: meta.is_dir(),
            readonly: meta.permissions().readonly(),
        })
    }

    fn canonicalize(&self, path: &Path) -> Result<PathBuf, SeamError> {
        self.resolve_path(path, true)
    }
}

// ---------------------------------------------------------------------------
// HTTP seam
// ---------------------------------------------------------------------------

/// HTTP verb for [`HttpRequest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    Get,
    Post,
    Put,
    Patch,
    Delete,
    Head,
}

/// Transport-neutral HTTP request passed across [`HttpSeam`].
///
/// `Debug` redacts credential-bearing headers and raw body bytes so bearer
/// tokens or authority instruments cannot enter diagnostic logs.
#[derive(Clone, PartialEq, Eq)]
pub struct HttpRequest {
    pub method: HttpMethod,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub timeout: Option<Duration>,
}

impl fmt::Debug for HttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_headers: Vec<(&str, &str)> = self
            .headers
            .iter()
            .map(|(k, v)| {
                let lower = k.to_ascii_lowercase();
                let sensitive = matches!(
                    lower.as_str(),
                    "authorization" | "proxy-authorization" | "x-api-key" | "cookie"
                );
                (
                    k.as_str(),
                    if sensitive { "[REDACTED]" } else { v.as_str() },
                )
            })
            .collect();
        f.debug_struct("HttpRequest")
            .field("method", &self.method)
            .field("url", &self.url)
            .field("headers", &redacted_headers)
            .field("body_bytes", &self.body.len())
            .field("timeout", &self.timeout)
            .finish()
    }
}

/// Transport-neutral HTTP response returned by [`HttpSeam`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// Case-insensitive lookup of the first matching response header.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Transport failure returned by [`HttpSeam`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum HttpError {
    /// Request or connect deadline elapsed.
    #[error("HTTP timeout: {detail}")]
    Timeout { is_connect: bool, detail: String },
    /// TCP/TLS connection could not be established.
    #[error("HTTP connect error: {detail}")]
    Connect { detail: String },
    /// Reading or decoding the response stream failed.
    #[error("HTTP body error: {detail}")]
    Body { detail: String },
    /// Request could not be constructed by the transport.
    #[error("HTTP builder error: {detail}")]
    Builder { detail: String },
    /// Any other transport error.
    #[error("HTTP transport error: {detail}")]
    Transport { detail: String },
    /// Response body exceeded the caller's fail-closed byte cap.
    #[error("HTTP response body exceeded cap of {max_bytes} bytes")]
    BodyTooLarge { max_bytes: usize },
}

/// Async HTTP request/response seam for offline connector contract tests and
/// injectable production transports.
#[async_trait]
pub trait HttpSeam: Send + Sync + fmt::Debug {
    /// Execute one HTTP request and return the full response.
    ///
    /// # Errors
    /// Returns [`HttpError`] on transport, timeout, or builder failures.
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, HttpError>;

    /// Execute one HTTP request and fail closed if the response body exceeds
    /// `max_body_bytes`.
    ///
    /// # Errors
    /// Returns [`HttpError::BodyTooLarge`] if the response exceeds
    /// `max_body_bytes`, or any transport error from [`Self::send`].
    async fn send_bounded(
        &self,
        request: HttpRequest,
        max_body_bytes: usize,
    ) -> Result<HttpResponse, HttpError> {
        let resp = self.send(request).await?;
        if resp.body.len() > max_body_bytes {
            return Err(HttpError::BodyTooLarge {
                max_bytes: max_body_bytes,
            });
        }
        Ok(resp)
    }
}

/// Fail-closed placeholder [`HttpSeam`] used inside `arcana-core` when no HTTP
/// transport adapter (such as `arcana_connectors::seams::ReqwestHttpSeam`) has
/// been attached.
#[derive(Debug, Default, Clone, Copy)]
pub struct UnconfiguredHttp;

#[async_trait]
impl HttpSeam for UnconfiguredHttp {
    async fn send(&self, _request: HttpRequest) -> Result<HttpResponse, HttpError> {
        Err(HttpError::Transport {
            detail: "no HTTP transport attached to SystemSeams".to_owned(),
        })
    }
}

// ---------------------------------------------------------------------------
// Subprocess seam
// ---------------------------------------------------------------------------

/// How a subprocess terminated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubprocessTermination {
    /// Exited normally (check `exit_code` and `success`).
    Exited,
    /// Exceeded its configured timeout and was terminated.
    TimedOut,
    /// Cancelled via its [`CancellationToken`].
    Cancelled,
    /// Terminated by a signal number.
    Signal(i32),
}

/// Captured subprocess output returned by [`SubprocessSeam`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubprocessOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub exit_code: Option<i32>,
    pub success: bool,
    pub termination: SubprocessTermination,
}

/// Declarative subprocess request routed through [`SubprocessSeam`].
///
/// Requires a validated [`CleanEnv`] by construction — there is no ambient
/// environment escape hatch.
#[derive(Debug, Clone)]
pub struct SubprocessRequest {
    pub program: PathBuf,
    pub args: Vec<OsString>,
    pub env: CleanEnv,
    pub cwd: Option<PathBuf>,
    pub timeout: Duration,
}

/// Mockable subprocess execution seam.
///
/// In production, [`SystemSubprocess`] delegates exclusively to
/// `arcana_execution_boundary::ProcessSpec` and never spawns raw processes
/// directly.
#[async_trait]
pub trait SubprocessSeam: Send + Sync + fmt::Debug {
    /// Execute `request` under `cancel`.
    ///
    /// # Errors
    /// Returns [`SeamError::Subprocess`] or [`SeamError::UnsupportedPlatform`].
    async fn run(
        &self,
        request: SubprocessRequest,
        cancel: CancellationToken,
    ) -> Result<SubprocessOutput, SeamError>;
}

/// Production [`SubprocessSeam`] delegating exclusively to
/// `crates/execution-boundary` (`ProcessSpec::run`).
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemSubprocess;

impl SystemSubprocess {
    /// Construct the production execution-boundary subprocess seam.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

#[async_trait]
impl SubprocessSeam for SystemSubprocess {
    #[cfg(unix)]
    async fn run(
        &self,
        request: SubprocessRequest,
        cancel: CancellationToken,
    ) -> Result<SubprocessOutput, SeamError> {
        use arcana_execution_boundary::{ProcessSpec, Termination};

        let mut spec = ProcessSpec::new(&request.program, request.env)
            .args(request.args)
            .timeout(request.timeout);
        if let Some(cwd) = request.cwd {
            spec = spec.cwd(cwd);
        }
        let output = spec
            .run(cancel)
            .await
            .map_err(|err| SeamError::Subprocess(err.to_string()))?;
        let termination = match output.termination {
            Termination::Exited(_) => SubprocessTermination::Exited,
            Termination::TimedOut => SubprocessTermination::TimedOut,
            Termination::Cancelled => SubprocessTermination::Cancelled,
            Termination::Signal(sig) => SubprocessTermination::Signal(sig),
        };
        Ok(SubprocessOutput {
            stdout: output.stdout,
            stderr: output.stderr,
            exit_code: output.exit_code,
            success: output.success,
            termination,
        })
    }

    #[cfg(not(unix))]
    async fn run(
        &self,
        _request: SubprocessRequest,
        _cancel: CancellationToken,
    ) -> Result<SubprocessOutput, SeamError> {
        Err(SeamError::UnsupportedPlatform(
            "execution-boundary subprocess execution requires unix",
        ))
    }
}

// ---------------------------------------------------------------------------
// SystemSeams production bundle
// ---------------------------------------------------------------------------

/// Production dependency-seam bundle delegating to OS clocks, OS/CleanEnv
/// lookups, `std::fs`, an optional attached HTTP transport, and
/// `crates/execution-boundary`.
#[derive(Debug, Clone)]
pub struct SystemSeams {
    clock: Arc<dyn ClockSeam>,
    env: Arc<dyn EnvSeam>,
    fs: Arc<dyn FsSeam>,
    http: Arc<dyn HttpSeam>,
    subprocess: Arc<dyn SubprocessSeam>,
}

impl Default for SystemSeams {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemSeams {
    /// Construct the default production seam bundle.
    #[must_use]
    pub fn new() -> Self {
        Self {
            clock: Arc::new(SystemClock::new()),
            env: Arc::new(SystemEnv::process()),
            fs: Arc::new(SystemFs::unscoped()),
            http: Arc::new(UnconfiguredHttp),
            subprocess: Arc::new(SystemSubprocess::new()),
        }
    }

    /// Replace the clock seam.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn ClockSeam>) -> Self {
        self.clock = clock;
        self
    }

    /// Replace the environment seam.
    #[must_use]
    pub fn with_env(mut self, env: Arc<dyn EnvSeam>) -> Self {
        self.env = env;
        self
    }

    /// Replace the environment seam with a [`CleanEnv`]-backed read-only view.
    #[must_use]
    pub fn with_clean_env(mut self, clean: CleanEnv) -> Self {
        self.env = Arc::new(SystemEnv::from_clean_env(clean));
        self
    }

    /// Replace the filesystem seam.
    #[must_use]
    pub fn with_fs(mut self, fs: Arc<dyn FsSeam>) -> Self {
        self.fs = fs;
        self
    }

    /// Replace the filesystem seam with a root-scoped [`SystemFs`].
    #[must_use]
    pub fn with_scoped_fs(mut self, root: PathBuf) -> Self {
        self.fs = Arc::new(SystemFs::scoped(root));
        self
    }

    /// Replace the HTTP seam (for example with `ReqwestHttpSeam` in
    /// `arcana-connectors`).
    #[must_use]
    pub fn with_http(mut self, http: Arc<dyn HttpSeam>) -> Self {
        self.http = http;
        self
    }

    /// Replace the subprocess seam.
    #[must_use]
    pub fn with_subprocess(mut self, subprocess: Arc<dyn SubprocessSeam>) -> Self {
        self.subprocess = subprocess;
        self
    }

    /// Borrow the clock seam.
    #[must_use]
    pub fn clock(&self) -> &dyn ClockSeam {
        self.clock.as_ref()
    }

    /// Clone the shared clock seam handle.
    #[must_use]
    pub fn clock_arc(&self) -> Arc<dyn ClockSeam> {
        Arc::clone(&self.clock)
    }

    /// Borrow the environment seam.
    #[must_use]
    pub fn env(&self) -> &dyn EnvSeam {
        self.env.as_ref()
    }

    /// Clone the shared environment seam handle.
    #[must_use]
    pub fn env_arc(&self) -> Arc<dyn EnvSeam> {
        Arc::clone(&self.env)
    }

    /// Borrow the filesystem seam.
    #[must_use]
    pub fn fs(&self) -> &dyn FsSeam {
        self.fs.as_ref()
    }

    /// Clone the shared filesystem seam handle.
    #[must_use]
    pub fn fs_arc(&self) -> Arc<dyn FsSeam> {
        Arc::clone(&self.fs)
    }

    /// Borrow the HTTP seam.
    #[must_use]
    pub fn http(&self) -> &dyn HttpSeam {
        self.http.as_ref()
    }

    /// Clone the shared HTTP seam handle.
    #[must_use]
    pub fn http_arc(&self) -> Arc<dyn HttpSeam> {
        Arc::clone(&self.http)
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

// ---------------------------------------------------------------------------
// Deterministic in-memory TestSeams (strictly cfg(any(test, feature = "test-seams")))
// ---------------------------------------------------------------------------

#[cfg(any(test, feature = "test-seams"))]
mod test_doubles {
    use std::collections::{BTreeMap, VecDeque};
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex, RwLock};
    use std::time::Duration;

    use async_trait::async_trait;
    use time::OffsetDateTime;
    use tokio::time::Instant;
    use tokio_util::sync::CancellationToken;

    use super::{
        is_valid_env_key, normalize_lexical, os_value_to_utf8, ClockSeam, EnvSeam, FsMetadata,
        FsSeam, HttpError, HttpRequest, HttpResponse, HttpSeam, SeamError, SubprocessOutput,
        SubprocessRequest, SubprocessSeam, SystemSeams,
    };

    /// Fixed default deterministic UTC origin (`2026-12-26T00:00:00Z`).
    const DEFAULT_TEST_UTC_UNIX_SECS: i64 = 1_798_243_200;

    /// Deterministic in-memory clock that never sleeps wall time.
    #[derive(Debug)]
    pub struct TestClock {
        base_instant: Instant,
        utc_origin: RwLock<OffsetDateTime>,
        elapsed_nanos: AtomicU64,
        sleeps: Mutex<Vec<Duration>>,
    }

    impl Default for TestClock {
        fn default() -> Self {
            Self::new()
        }
    }

    impl TestClock {
        /// Create a deterministic clock anchored at `2026-12-26T00:00:00Z`.
        #[must_use]
        pub fn new() -> Self {
            let utc = OffsetDateTime::from_unix_timestamp(DEFAULT_TEST_UTC_UNIX_SECS)
                .unwrap_or(OffsetDateTime::UNIX_EPOCH);
            Self {
                base_instant: Instant::now(),
                utc_origin: RwLock::new(utc),
                elapsed_nanos: AtomicU64::new(0),
                sleeps: Mutex::new(Vec::new()),
            }
        }

        /// Advance the virtual monotonic and UTC clocks by `delta`.
        pub fn advance(&self, delta: Duration) {
            let nanos = u64::try_from(delta.as_nanos()).unwrap_or(u64::MAX);
            let _ = self
                .elapsed_nanos
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                    Some(cur.saturating_add(nanos))
                });
        }

        /// Reset the UTC origin to `utc` and zero elapsed offset.
        pub fn set_utc(&self, utc: OffsetDateTime) {
            if let Ok(mut guard) = self.utc_origin.write() {
                *guard = utc;
            }
            self.elapsed_nanos.store(0, Ordering::Release);
        }

        /// Return total virtual time elapsed since construction.
        #[must_use]
        pub fn elapsed(&self) -> Duration {
            Duration::from_nanos(self.elapsed_nanos.load(Ordering::Acquire))
        }

        /// Return all durations passed to [`ClockSeam::sleep`] in order.
        #[must_use]
        pub fn recorded_sleeps(&self) -> Vec<Duration> {
            self.sleeps
                .lock()
                .map(|guard| guard.clone())
                .unwrap_or_default()
        }
    }

    #[async_trait]
    impl ClockSeam for TestClock {
        fn now_instant(&self) -> Instant {
            self.base_instant
                .checked_add(self.elapsed())
                .unwrap_or(self.base_instant)
        }

        fn now_utc(&self) -> OffsetDateTime {
            let origin = self
                .utc_origin
                .read()
                .map_or(OffsetDateTime::UNIX_EPOCH, |guard| *guard);
            let nanos =
                i64::try_from(self.elapsed_nanos.load(Ordering::Acquire)).unwrap_or(i64::MAX);
            origin + time::Duration::nanoseconds(nanos)
        }

        async fn sleep(&self, duration: Duration) {
            if let Ok(mut guard) = self.sleeps.lock() {
                guard.push(duration);
            }
            self.advance(duration);
        }
    }

    /// Deterministic in-memory environment map that never touches process env.
    #[derive(Debug, Default)]
    pub struct TestEnv {
        vars: RwLock<BTreeMap<String, OsString>>,
    }

    impl TestEnv {
        /// Construct an empty environment.
        #[must_use]
        pub fn new() -> Self {
            Self::default()
        }

        /// Insert a UTF-8 key/value pair.
        pub fn set(&self, key: impl Into<String>, value: impl Into<String>) {
            if let Ok(mut guard) = self.vars.write() {
                guard.insert(key.into(), OsString::from(value.into()));
            }
        }

        /// Insert a raw `OsString` value (useful for testing non-UTF-8 fail-closed handling).
        pub fn set_os(&self, key: impl Into<String>, value: OsString) {
            if let Ok(mut guard) = self.vars.write() {
                guard.insert(key.into(), value);
            }
        }

        /// Remove a key from the in-memory environment.
        pub fn remove(&self, key: &str) {
            if let Ok(mut guard) = self.vars.write() {
                guard.remove(key);
            }
        }
    }

    impl EnvSeam for TestEnv {
        fn get(&self, key: &str) -> Option<String> {
            self.get_os(key).and_then(os_value_to_utf8)
        }

        fn get_os(&self, key: &str) -> Option<OsString> {
            if !is_valid_env_key(key) {
                return None;
            }
            self.vars
                .read()
                .ok()
                .and_then(|guard| guard.get(key).cloned())
        }
    }

    /// Deterministic in-memory filesystem fake with optional root scoping.
    #[derive(Debug, Default)]
    pub struct TestFs {
        root: Option<PathBuf>,
        files: RwLock<BTreeMap<PathBuf, Vec<u8>>>,
    }

    impl TestFs {
        /// Construct an unscoped in-memory filesystem.
        #[must_use]
        pub fn new() -> Self {
            Self::default()
        }

        /// Construct an in-memory filesystem confined to `root`.
        #[must_use]
        pub fn scoped(root: &Path) -> Self {
            Self {
                root: Some(normalize_lexical(root)),
                files: RwLock::new(BTreeMap::new()),
            }
        }

        fn resolve(&self, path: &Path) -> Result<PathBuf, SeamError> {
            let Some(root) = &self.root else {
                return Ok(normalize_lexical(path));
            };
            let candidate = if path.is_absolute() {
                normalize_lexical(path)
            } else {
                normalize_lexical(&root.join(path))
            };
            if !candidate.starts_with(root) {
                return Err(SeamError::PathOutsideScope {
                    root: root.clone(),
                    path: path.to_path_buf(),
                });
            }
            Ok(candidate)
        }

        /// Seed a file directly in memory.
        ///
        /// # Errors
        /// Returns [`SeamError`] if `path` escapes scope or the lock is poisoned.
        pub fn seed_file(
            &self,
            path: impl AsRef<Path>,
            bytes: impl Into<Vec<u8>>,
        ) -> Result<(), SeamError> {
            let key = self.resolve(path.as_ref())?;
            let mut guard = self.files.write().map_err(|_| SeamError::LockPoisoned)?;
            guard.insert(key, bytes.into());
            Ok(())
        }
    }

    impl FsSeam for TestFs {
        fn read_to_string(&self, path: &Path) -> Result<String, SeamError> {
            let bytes = self.read_bytes(path)?;
            String::from_utf8(bytes).map_err(|err| SeamError::Io(err.to_string()))
        }

        fn read_bytes(&self, path: &Path) -> Result<Vec<u8>, SeamError> {
            let key = self.resolve(path)?;
            let guard = self.files.read().map_err(|_| SeamError::LockPoisoned)?;
            guard
                .get(&key)
                .cloned()
                .ok_or_else(|| SeamError::Io(format!("not found: {}", key.display())))
        }

        fn write_bytes(&self, path: &Path, content: &[u8]) -> Result<(), SeamError> {
            let key = self.resolve(path)?;
            let mut guard = self.files.write().map_err(|_| SeamError::LockPoisoned)?;
            guard.insert(key, content.to_vec());
            Ok(())
        }

        fn metadata(&self, path: &Path) -> Result<FsMetadata, SeamError> {
            let key = self.resolve(path)?;
            let guard = self.files.read().map_err(|_| SeamError::LockPoisoned)?;
            let bytes = guard
                .get(&key)
                .ok_or_else(|| SeamError::Io(format!("not found: {}", key.display())))?;
            Ok(FsMetadata {
                len: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
                is_file: true,
                is_dir: false,
                readonly: false,
            })
        }

        fn canonicalize(&self, path: &Path) -> Result<PathBuf, SeamError> {
            self.resolve(path)
        }
    }

    /// Scripted in-memory HTTP double that never binds sockets.
    #[derive(Debug, Default)]
    pub struct TestHttp {
        queue: Mutex<VecDeque<Result<HttpResponse, HttpError>>>,
        recorded: Mutex<Vec<HttpRequest>>,
    }

    impl TestHttp {
        /// Create an empty scripted HTTP double.
        #[must_use]
        pub fn new() -> Self {
            Self::default()
        }

        /// Enqueue a response or transport error.
        pub fn push(&self, outcome: Result<HttpResponse, HttpError>) {
            if let Ok(mut guard) = self.queue.lock() {
                guard.push_back(outcome);
            }
        }

        /// Snapshot all requests observed so far.
        #[must_use]
        pub fn recorded_requests(&self) -> Vec<HttpRequest> {
            self.recorded
                .lock()
                .map(|guard| guard.clone())
                .unwrap_or_default()
        }
    }

    #[async_trait]
    impl HttpSeam for TestHttp {
        async fn send(&self, request: HttpRequest) -> Result<HttpResponse, HttpError> {
            if let Ok(mut guard) = self.recorded.lock() {
                guard.push(request);
            }
            let next = self
                .queue
                .lock()
                .map_err(|_| HttpError::Transport {
                    detail: "test HTTP queue lock poisoned".to_owned(),
                })?
                .pop_front();
            next.unwrap_or_else(|| {
                Err(HttpError::Transport {
                    detail: "test HTTP queue exhausted".to_owned(),
                })
            })
        }
    }

    /// Scripted in-memory subprocess double that never spawns OS processes.
    #[derive(Debug, Default)]
    pub struct TestSubprocess {
        queue: Mutex<VecDeque<Result<SubprocessOutput, SeamError>>>,
        recorded: Mutex<Vec<SubprocessRequest>>,
    }

    impl TestSubprocess {
        /// Create an empty scripted subprocess double.
        #[must_use]
        pub fn new() -> Self {
            Self::default()
        }

        /// Enqueue a subprocess outcome.
        pub fn push(&self, outcome: Result<SubprocessOutput, SeamError>) {
            if let Ok(mut guard) = self.queue.lock() {
                guard.push_back(outcome);
            }
        }

        /// Snapshot all requests observed so far.
        #[must_use]
        pub fn recorded_requests(&self) -> Vec<SubprocessRequest> {
            self.recorded
                .lock()
                .map(|guard| guard.clone())
                .unwrap_or_default()
        }
    }

    #[async_trait]
    impl SubprocessSeam for TestSubprocess {
        async fn run(
            &self,
            request: SubprocessRequest,
            _cancel: CancellationToken,
        ) -> Result<SubprocessOutput, SeamError> {
            if let Ok(mut guard) = self.recorded.lock() {
                guard.push(request);
            }
            let next = self
                .queue
                .lock()
                .map_err(|_| SeamError::LockPoisoned)?
                .pop_front();
            next.unwrap_or_else(|| {
                Err(SeamError::Subprocess(
                    "test subprocess queue exhausted".to_owned(),
                ))
            })
        }
    }

    /// Complete deterministic in-memory seam bundle for offline tests.
    ///
    /// Strictly gated behind `#[cfg(any(test, feature = "test-seams"))]`.
    #[derive(Debug, Clone)]
    pub struct TestSeams {
        pub clock: Arc<TestClock>,
        pub env: Arc<TestEnv>,
        pub fs: Arc<TestFs>,
        pub http: Arc<TestHttp>,
        pub subprocess: Arc<TestSubprocess>,
    }

    impl Default for TestSeams {
        fn default() -> Self {
            Self::new()
        }
    }

    impl TestSeams {
        /// Build a fresh deterministic seam bundle.
        #[must_use]
        pub fn new() -> Self {
            Self {
                clock: Arc::new(TestClock::new()),
                env: Arc::new(TestEnv::new()),
                fs: Arc::new(TestFs::new()),
                http: Arc::new(TestHttp::new()),
                subprocess: Arc::new(TestSubprocess::new()),
            }
        }

        /// Project this fake bundle into a trait-object [`SystemSeams`] container.
        #[must_use]
        pub fn into_system_seams(&self) -> SystemSeams {
            SystemSeams::new()
                .with_clock(Arc::clone(&self.clock) as Arc<dyn ClockSeam>)
                .with_env(Arc::clone(&self.env) as Arc<dyn EnvSeam>)
                .with_fs(Arc::clone(&self.fs) as Arc<dyn FsSeam>)
                .with_http(Arc::clone(&self.http) as Arc<dyn HttpSeam>)
                .with_subprocess(Arc::clone(&self.subprocess) as Arc<dyn SubprocessSeam>)
        }
    }
}

#[cfg(any(test, feature = "test-seams"))]
pub use test_doubles::{TestClock, TestEnv, TestFs, TestHttp, TestSeams, TestSubprocess};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::collections::VecDeque;
    use std::ffi::OsString;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use async_trait::async_trait;
    use serde_json::json;
    use tempfile::TempDir;
    use tokio_util::sync::CancellationToken;

    use super::{ClockSeam, EnvSeam, FsSeam, SeamError, TestSeams};
    use crate::agent_loop::{Driver, DriverConfig, TerminalReason};
    use crate::connector::{
        ConnectorError, ConnectorResponse, ExecuteRequest, ModelConnector, Usage,
        IDEMPOTENCY_CONFLICT,
    };
    use crate::cost::{CostTracker, CostWindow};
    use crate::execution::CapabilityExecutor;
    use crate::hooks::audit::AuditLog;
    use crate::hooks::HookChain;
    use crate::permission::interactive::{AutoFromEnv, InteractiveDirective, ENV_AUTO_DIRECTIVE};
    use crate::permission::{LayerDecision, PermissionCascade, PermissionLayer, SchemaLayer};
    use crate::tool::ToolDispatcher;

    struct ScriptedConnector {
        outcomes: Mutex<VecDeque<Result<ConnectorResponse, ConnectorError>>>,
        dispatch_budget: Option<Duration>,
    }

    impl ScriptedConnector {
        fn new(
            outcomes: Vec<Result<ConnectorResponse, ConnectorError>>,
            dispatch_budget: Option<Duration>,
        ) -> Self {
            Self {
                outcomes: Mutex::new(outcomes.into()),
                dispatch_budget,
            }
        }
    }

    #[async_trait]
    impl ModelConnector for ScriptedConnector {
        fn upstream_dispatch_budget(&self) -> Option<Duration> {
            self.dispatch_budget
        }

        async fn execute(
            &self,
            _request: ExecuteRequest,
        ) -> Result<ConnectorResponse, ConnectorError> {
            self.outcomes
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or_else(|| Err(ConnectorError::Transport("queue empty".to_owned())))
        }
    }

    fn ok_response(text: &str) -> ConnectorResponse {
        ConnectorResponse {
            id: "resp-seam".to_owned(),
            connector: "test".to_owned(),
            model: "test-model".to_owned(),
            result: text.to_owned(),
            usage: Usage {
                input_tokens: 10,
                output_tokens: 5,
                total_tokens: 15,
                cost_usd: 0.01,
                ..Usage::default()
            },
            latency_ms: 1,
            status: "success".to_owned(),
            error: None,
            first_dispatch_observation: None,
            finish_reason: None,
        }
    }

    fn in_flight_conflict() -> ConnectorError {
        ConnectorError::Logical {
            http_status: 409,
            kind: IDEMPOTENCY_CONFLICT.to_owned(),
            message: "still running".to_owned(),
            retryable: true,
            recommendation: "retry".to_owned(),
            retry_after: None,
            first_dispatch_observation: None,
        }
    }

    fn make_test_executor(audit_dir: &TempDir) -> CapabilityExecutor {
        let schema_dispatcher = Arc::new(ToolDispatcher::new());
        let cascade = PermissionCascade::new(vec![
            Arc::new(SchemaLayer::new(schema_dispatcher)),
            Arc::new(AutoFromEnv::with_directive(InteractiveDirective::Allow)),
        ]);
        CapabilityExecutor::new(
            ToolDispatcher::new(),
            cascade,
            HookChain::new(),
            AuditLog::new(audit_dir.path()).unwrap(),
        )
    }

    #[tokio::test]
    async fn deterministic_clock_and_env_seams() {
        let pure_start = std::time::Instant::now();
        let seams = TestSeams::new();

        // 1. Env-config seam: resolve ARCANA_PERMISSION_AUTO without touching OS env.
        assert_eq!(
            AutoFromEnv::from_env_seam(seams.env.as_ref()).directive(),
            InteractiveDirective::Ask
        );
        seams.env.set(ENV_AUTO_DIRECTIVE, "allow");
        let allow_layer = AutoFromEnv::from_env_seam(seams.env.as_ref());
        assert_eq!(allow_layer.directive(), InteractiveDirective::Allow);
        assert!(matches!(
            allow_layer.evaluate("read", &json!({})).await,
            LayerDecision::Allow
        ));
        seams.env.set(ENV_AUTO_DIRECTIVE, "deny");
        assert_eq!(
            AutoFromEnv::from_env_seam(seams.env.as_ref()).directive(),
            InteractiveDirective::Deny
        );

        // 2. Cost-window seam: record spend, verify cap check, expire via TestClock without sleeping.
        let tracker = Arc::new(CostTracker::new());
        let window = CostWindow::new(
            Arc::clone(&tracker),
            Arc::clone(&seams.clock) as Arc<dyn ClockSeam>,
            Duration::from_secs(60),
        );
        window.record_usd(0.40);
        assert_eq!(window.spent_micros_in_window(), 400_000);
        assert!(window.check_window_budget(0.50).is_ok());
        window.record_usd(0.25);
        assert_eq!(window.spent_micros_in_window(), 650_000);
        assert!(window.check_window_budget(0.50).is_err());

        seams.clock.advance(Duration::from_secs(61));
        assert_eq!(window.spent_micros_in_window(), 0);
        assert!(window.check_window_budget(0.50).is_ok());
        assert!(
            pure_start.elapsed() < Duration::from_millis(50),
            "env and cost-window seam checks must finish in <50ms, took {:?}",
            pure_start.elapsed()
        );

        // 3. Agent loop timeout / retry backoff via injected TestClock (zero wall sleep).
        let audit_dir = TempDir::new().unwrap();
        let executor = make_test_executor(&audit_dir);
        let driver_start = std::time::Instant::now();

        // 3a. Transient timeout with 5s backoff succeeds on retry immediately via TestClock.
        let retry_connector = ScriptedConnector::new(
            vec![
                Err(ConnectorError::Timeout("simulated 30s timeout".to_owned())),
                Ok(ok_response("recovered-offline")),
            ],
            Some(Duration::from_secs(10)),
        );
        let mut config = DriverConfig::new("test");
        config.connector_retry_backoff = Duration::from_secs(5);
        config.require_action = false;
        let driver = Driver::new(
            &retry_connector,
            &executor,
            Arc::new(CostTracker::new()),
            CancellationToken::new(),
            config,
        )
        .with_clock(Arc::clone(&seams.clock) as Arc<dyn ClockSeam>);
        let out = driver.run("retry-check").await;
        assert_eq!(out.reason, TerminalReason::Completed);
        assert_eq!(out.final_text.as_deref(), Some("recovered-offline"));
        assert!(seams
            .clock
            .recorded_sleeps()
            .contains(&Duration::from_secs(5)));

        // 3b. In-flight deadline expiry (40s virtual budget) completes instantly on TestClock.
        let deadline_clock = Arc::new(super::TestClock::new());
        let conflict_connector = ScriptedConnector::new(
            (0..8).map(|_| Err(in_flight_conflict())).collect(),
            Some(Duration::from_secs(10)),
        );
        let mut deadline_cfg = DriverConfig::new("test");
        deadline_cfg.require_action = false;
        let deadline_driver = Driver::new(
            &conflict_connector,
            &executor,
            Arc::new(CostTracker::new()),
            CancellationToken::new(),
            deadline_cfg,
        )
        .with_clock(Arc::clone(&deadline_clock) as Arc<dyn ClockSeam>);
        let deadline_out = deadline_driver.run("deadline-check").await;
        assert_eq!(deadline_out.reason, TerminalReason::ConnectorFatal);
        assert!(deadline_clock.elapsed() >= Duration::from_secs(40));

        // 45s of virtual driver backoff + in-flight deadline must never sleep wall time.
        assert!(
            driver_start.elapsed() < Duration::from_secs(2),
            "45s virtual driver loop must not sleep real wall time, took {:?}",
            driver_start.elapsed()
        );
    }

    #[test]
    fn test_seams_missing_and_non_utf8_env_fails_closed() {
        let seams = TestSeams::new();
        assert_eq!(seams.env.get("MISSING_KEY"), None);
        assert_eq!(seams.env.get(""), None);
        assert_eq!(seams.env.get("BAD=KEY"), None);
        assert_eq!(seams.env.get("BAD\0KEY"), None);

        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            seams
                .env
                .set_os("NON_UTF8_KEY", OsString::from_vec(vec![0xff, 0xfe, b'a']));
            assert_eq!(seams.env.get("NON_UTF8_KEY"), None);
            assert!(seams.env.get_os("NON_UTF8_KEY").is_some());
        }

        // Scoped TestFs also fails closed outside root.
        let scoped = super::TestFs::scoped(std::path::Path::new("/sandbox"));
        scoped.seed_file("ok.txt", b"hello").unwrap();
        assert_eq!(
            scoped
                .read_to_string(std::path::Path::new("ok.txt"))
                .unwrap(),
            "hello"
        );
        assert!(matches!(
            scoped.read_bytes(std::path::Path::new("/etc/passwd")),
            Err(SeamError::PathOutsideScope { .. })
        ));
    }
}
