//! Structural guard: no CLI test that starts the `arcana` binary on a
//! `--work-item` path may leave `CREDENTIALS_DIRECTORY` unset.
//!
//! `arcana run --work-item` reads the task-run authority file through
//! `task_run_authority_config::locate`: `$CREDENTIALS_DIRECTORY/...` when that
//! is absolute, otherwise the real host file under `/etc/arcanada`. On a host
//! that has that file, a test spawn without the variable would present the
//! host's instrument to the production verification route. This guard makes
//! the isolation a checked rule instead of a convention: in every test file
//! that starts the binary and mentions `--work-item`, each spawn site needs its
//! own `CREDENTIALS_DIRECTORY` setting.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

const SPAWNS: [&str; 2] = ["cargo_bin(\"arcana\")", "CARGO_BIN_EXE_arcana"];
const ISOLATION: &str = "\"CREDENTIALS_DIRECTORY\"";
const WORK_ITEM: &str = "\"--work-item\"";

fn count(text: &str, needle: &str) -> usize {
    text.matches(needle).count()
}

#[test]
fn every_work_item_spawn_sets_credentials_directory() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let this = Path::new(file!()).file_name().unwrap().to_owned();
    let mut checked = 0;
    let mut offenders = Vec::new();
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) != Some("rs")
            || path.file_name() == Some(this.as_os_str())
        {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let spawns: usize = SPAWNS.iter().map(|s| count(&text, s)).sum();
        if spawns == 0 || !text.contains(WORK_ITEM) {
            continue;
        }
        checked += 1;
        let isolated = count(&text, ISOLATION);
        if isolated < spawns {
            offenders.push(format!(
                "{}: {spawns} spawn(s), {isolated} CREDENTIALS_DIRECTORY setting(s)",
                path.display()
            ));
        }
    }
    assert!(
        checked >= 8,
        "the guard found only {checked} work-item test files"
    );
    assert!(offenders.is_empty(), "{offenders:#?}");
}
