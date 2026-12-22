//! `examples/xiryu_bridge`: a xiryu model drives machine code through `mukoz check`. The driver is
//! tested here without xiryu; the whole example needs the xiryu CLI (`$XIRYU_BIN`, else on PATH) and
//! prints a structured skip without it.
use serde_json::{json, Value};
use std::io::Write;
use std::process::{Command, Stdio};

/// Send the requests to the driver of one binary and return its answers.
fn drive(isa: &str, binary: &str, flags: &[&str], actions: &[&str]) -> Vec<Value> {
    let mut child = Command::new("python3")
        .arg("examples/xiryu_bridge/driver.py")
        .arg(format!("fixtures/{isa}/{binary}.bin"))
        .args(["--isa", isa, "--mukoz", env!("CARGO_BIN_EXE_mukoz")])
        .args(flags)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start the driver");
    let mut requests = vec![json!({"op": "reset"})];
    requests.extend(actions.iter().map(|a| json!({"op": "step", "action": a})));
    let text: String = requests.iter().map(|r| format!("{r}\n")).collect();
    child.stdin.take().unwrap().write_all(text.as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let answers: Vec<Value> = String::from_utf8(out.stdout).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(answers.len(), requests.len());
    answers
}

const START: u64 = u64::MAX - 3;

#[test]
fn the_driver_reports_the_state_the_machine_code_left() {
    for isa in ["x86_64", "aarch64"] {
        let a = drive(isa, "checked_inc", &[], &["add2", "add2", "add1", "add1"]);
        assert_eq!(a[0], json!({"state": {"count": START}}), "{isa}");
        for (answer, outcome, used) in [(&a[1], "applied", 2), (&a[2], "rejected", 2), (&a[3], "applied", 3), (&a[4], "rejected", 3)] {
            assert_eq!(*answer, json!({"outcome": outcome, "state": {"count": START + used}}), "{isa}");
        }
    }
}

#[test]
fn a_broken_contract_is_an_error_unless_only_the_model_judges() {
    for isa in ["x86_64", "aarch64"] {
        let strict = drive(isa, "checked_inc_mut_nocheck", &[], &["add2", "add2"]);
        assert_eq!(strict[2]["outcome"], "error", "{isa}");
        assert!(strict[2]["detail"].as_str().unwrap().contains("ok_iff_no_overflow"), "{}", strict[2]);
        let model = drive(isa, "checked_inc_mut_nocheck", &["--model-only"], &["add2", "add2"]);
        assert_eq!(model[2], json!({"outcome": "applied", "state": {"count": 0}}), "{isa}");
    }
}

#[test]
fn a_machine_violation_is_an_error_even_if_only_the_model_judges() {
    let a = drive("x86_64", "add64_mut_clobber_rbx", &["--model-only"], &["add1"]);
    assert_eq!(a[1]["outcome"], "error", "{}", a[1]);
    assert!(a[1]["detail"].as_str().unwrap().contains("machine.abi.callee_saved"), "{}", a[1]);
}

#[test]
fn every_layer_gives_the_announced_result() {
    let on_path = || std::env::split_paths(&std::env::var_os("PATH")?).map(|d| d.join("xiryu")).find(|p| p.is_file());
    let Some(xiryu) = std::env::var_os("XIRYU_BIN").map(Into::into).or_else(on_path) else {
        eprintln!("{}", json!({"skipped": "XIRYU_UNAVAILABLE", "need": "xiryu on PATH or XIRYU_BIN"}));
        return;
    };
    let out = Command::new("python3")
        .arg("examples/xiryu_bridge/run.py")
        .args(["--mukoz", env!("CARGO_BIN_EXE_mukoz"), "--xiryu"])
        .arg(xiryu)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("run the example");
    assert!(out.status.success(), "{}\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
}
