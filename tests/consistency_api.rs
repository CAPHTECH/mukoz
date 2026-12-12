//! `mukoz::api::consistency` in a host process that forks without exec. A binary of its own: the
//! test sets `MUKOZ_SAT_SOLVER` / `MUKOZ_DRAT_CHECKER` for the in-process call.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::{Duration, Instant};

/// A child forked while a check runs holds copies of every descriptor of the host, among them the
/// write end of the pipe the guards watch. The check must not wait for that child to end.
#[test]
fn a_fork_of_the_host_does_not_hold_up_the_check() {
    let dir = std::env::temp_dir().join(format!("mukoz-consistency-test-{}-fork", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (solver, checker, started) = (dir.join("solver"), dir.join("checker"), dir.join("started"));
    // The first solving call waits 1 s, long enough to fork while the check runs.
    std::fs::write(&solver, format!("#!/bin/sh\n[ \"$1\" = --version ] && {{ echo slow 0; exit 0; }}\n[ -e {0} ] || {{ : > {0}; sleep 1; }}\nexit 1\n", started.display())).unwrap();
    std::fs::write(&checker, "#!/bin/sh\necho 'xiryu-kernel protocol 2'\n").unwrap();
    for p in [&solver, &checker] {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    // SAFETY: the only test of this binary; no other thread reads the environment yet.
    unsafe {
        std::env::set_var("MUKOZ_SAT_SOLVER", &solver);
        std::env::set_var("MUKOZ_DRAT_CHECKER", &checker);
    }
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || tx.send(mukoz::api::consistency(Path::new("fixtures/consistency/frame/suite.toml"), None).unwrap()));
    let deadline = Instant::now() + Duration::from_secs(5);
    while !started.exists() {
        assert!(Instant::now() < deadline, "the solver did not start");
        std::thread::sleep(Duration::from_millis(10));
    }
    // The child only waits, and ends by itself after 30 s.
    let child = unsafe { libc::fork() };
    if child == 0 {
        unsafe {
            libc::alarm(30);
            loop {
                libc::pause();
            }
        }
    }
    assert!(child > 0);
    let data = rx.recv_timeout(Duration::from_secs(10));
    unsafe {
        libc::kill(child, libc::SIGKILL);
        libc::waitpid(child, std::ptr::null_mut(), 0);
    }
    let data = data.expect("the check waited for the forked child");
    assert_eq!(data["verdict"], "UNDECIDED", "{data:#}");
    assert_eq!(data["undecided"][0]["reason"], "SOLVER_ERROR", "{data:#}");
}
