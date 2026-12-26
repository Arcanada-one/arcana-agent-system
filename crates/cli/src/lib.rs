//! Library facade for the `arcana` CLI binary.
//!
//! Hosts modules that are exercised both by the binary (`main.rs`) and by
//! integration tests. The binary stays a thin entrypoint; the substantive
//! logic lives here so it can be unit-tested without spawning a subprocess.

pub mod authority_config;
pub mod bootstrap;
pub mod cli;
pub mod demo;
pub mod effect;
pub mod ground_truth;
pub mod http_error;
pub mod interrupt;
pub mod kb_read;
pub mod learning_trace;
pub mod login;
pub mod models;
pub mod observation_export;
pub mod out;
pub mod permission_prompt;
pub mod receipt;
pub mod repl;
pub mod run;
pub mod seams;
pub mod status;
pub mod status_watch;
pub mod subagent;
pub mod usage;
pub mod work_item;
pub mod workspace;
