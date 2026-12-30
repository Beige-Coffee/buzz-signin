//! Directory sync against the server program itself, with a Postgres, a
//! provider and two Buzz servers played by `stack/tests/directory_checks.py`:
//! people who join and leave, relays that are down, slow or killed in the
//! middle, lost answers, races and restored backups. It takes about a minute
//! and needs Python 3, curl and Postgres's programs (DESIGN.md section 19).

use std::process::{Command, Stdio};

#[test]
fn directory_sync() {
    let checks = concat!(env!("CARGO_MANIFEST_DIR"), "/stack/tests/directory_checks.py");
    let run = Command::new("python3")
        .args(["-B", checks, "all", "--bin", env!("CARGO_BIN_EXE_buzz-signin")])
        .stdin(Stdio::null())
        .output()
        .expect("python3 starts");
    let said = [run.stdout, run.stderr].concat();
    assert!(run.status.success(), "{}", String::from_utf8_lossy(&said));
}
