//! `mukoz consistency` (ADR-35) on contracts and suites copied from kervex `slots/`
//! (`fixtures/consistency/`). Tests that need CaDiCaL and xiryu-kernel find them as mukoz does
//! (`$MUKOZ_SAT_SOLVER` / `$MUKOZ_DRAT_CHECKER`, else on PATH); when one is missing they print a
//! structured skip and check nothing. The tests of missing or lying programs always run what they can.

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

const CHAR_WIDTH: &str = "fixtures/consistency/char_width/suite.toml";
const WIDE: &str = "fixtures/consistency/char_width/wide/suite.toml";
const CURSOR: &str = "fixtures/consistency/line_editor_cursor/suite.toml";

fn tempdir(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("mukoz-consistency-test-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

/// `mukoz consistency <args>` with extra environment: exit code and envelope.
fn consistency(args: &[&str], env: &[(&str, &Path)]) -> (i32, Value) {
    let out = Command::new(env!("CARGO_BIN_EXE_mukoz")).arg("consistency").args(args).envs(env.iter().copied()).current_dir(env!("CARGO_MANIFEST_DIR")).output().unwrap();
    let v: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("bad json: {e}\n{}", String::from_utf8_lossy(&out.stdout)));
    assert_eq!(v["ok"], true, "{v:#}");
    (out.status.code().unwrap(), v)
}

/// The program mukoz would use, if it exists.
fn program(env: &str, name: &str) -> Option<PathBuf> {
    if let Some(p) = std::env::var_os(env) {
        return Some(p.into());
    }
    std::env::split_paths(&std::env::var_os("PATH")?).map(|d| d.join(name)).find(|p| p.is_file())
}

fn checker() -> Option<PathBuf> {
    let c = program("MUKOZ_DRAT_CHECKER", "xiryu-kernel");
    if c.is_none() {
        eprintln!("{}", serde_json::json!({ "skipped": "CHECKER_UNAVAILABLE", "need": "xiryu-kernel on PATH or MUKOZ_DRAT_CHECKER" }));
    }
    c
}

fn tools() -> Option<PathBuf> {
    if program("MUKOZ_SAT_SOLVER", "cadical").is_none() {
        eprintln!("{}", serde_json::json!({ "skipped": "SOLVER_UNAVAILABLE", "need": "cadical on PATH or MUKOZ_SAT_SOLVER" }));
        return None;
    }
    checker()
}

/// A solver that answers UNSAT to everything and writes a proof that proves nothing.
fn lying_solver(dir: &Path) -> PathBuf {
    let p = dir.join("lying-solver");
    std::fs::write(&p, "#!/bin/sh\n[ \"$1\" = --version ] && { echo lying-solver 0; exit 0; }\ncat >/dev/null\nfor a; do p=$a; done\n[ \"$p\" != - ] && echo 0 > \"$p\"\necho 's UNSATISFIABLE'\nexit 20\n").unwrap();
    std::fs::set_permissions(&p, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    p
}

/// A certified contradiction at an appended in-range code point, between the named claims; the stored
/// CNF and proof objects are accepted by a separate run of the checker.
fn assert_certified(suite: &str, tag: &str, core: &[&str]) {
    let Some(checker) = tools() else { return };
    let store = tempdir(tag);
    let (code, v) = consistency(&[suite, "--gate", "--store", store.to_str().unwrap()], &[]);
    let d = &v["data"];
    assert_eq!((code, d["verdict"].as_str()), (11, Some("CONTRADICTION")), "{d:#}");
    let c = &d["conflict"];
    let cp = u64::from_str_radix(c["values"]["input.cp"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
    assert!((0x1f1e6..=0x1f1ff).contains(&cp), "{c:#}");
    let got: Vec<&str> = c["core"].as_array().unwrap().iter().map(|x| x["property"].as_str().unwrap()).collect();
    assert_eq!(got, core, "{c:#}");
    assert!(c["core"].as_array().unwrap().iter().all(|x| x["abstracted"] == false && x["residual"].as_str().unwrap().contains("result.")), "{c:#}");
    let cert = &c["certificate"];
    assert_eq!(cert["checker"]["result"], "VERIFIED (UNSAT)");
    let objects = store.join("objects");
    assert_eq!(cert["stored"]["cnf"], cert["cnf_sha256"]);
    let out = Command::new(&checker).arg(objects.join(cert["stored"]["cnf"].as_str().unwrap())).arg(objects.join(cert["stored"]["proof"].as_str().unwrap())).output().unwrap();
    assert_eq!((out.status.code(), String::from_utf8_lossy(&out.stdout).trim()), (Some(0), "VERIFIED (UNSAT)"));
    let shown = Command::new(env!("CARGO_BIN_EXE_mukoz")).args(["show", d["id"].as_str().unwrap(), "--store", store.to_str().unwrap()]).output().unwrap();
    let shown: Value = serde_json::from_slice(&shown.stdout).unwrap();
    assert_eq!(shown["data"]["verdict"], "CONTRADICTION", "{shown:#}");
}

#[test]
fn char_width_with_wide_regional_indicators_contradicts_the_classification() {
    assert_certified(CHAR_WIDTH, "root", &["tty.char_width/display_width_classification", "tty.char_width/regional_indicator_wide"]);
}

#[test]
fn wide_module_with_wide_regional_indicators_contradicts_its_classification() {
    assert_certified(WIDE, "wide", &["tty.char_width.wide/is_wide_classification", "tty.char_width.wide/regional_indicator_wide"]);
}

#[test]
fn kill_to_end_is_not_a_contradiction() {
    if tools().is_none() {
        return;
    }
    let (code, v) = consistency(&[CURSOR, "--gate"], &[]);
    let d = &v["data"];
    assert_eq!((code, d["verdict"].as_str()), (0, Some("NO_CONTRADICTION_FOUND")), "{d:#}");
    assert_eq!(d["scope"]["cases_checked"], d["scope"]["cases_planned"]);
    assert_eq!(d["scope"]["cases_with_abstraction"], 0);
    assert!(d["conflict"].is_null() && d["undecided_total"] == 0, "{d:#}");
}

#[test]
fn api_data_equals_the_cli_data() {
    if tools().is_none() {
        return;
    }
    let (_, v) = consistency(&[CHAR_WIDTH], &[]);
    assert_eq!(mukoz::api::consistency(Path::new(CHAR_WIDTH), None).unwrap(), v["data"]);
}

#[test]
fn a_missing_solver_or_checker_is_undecided() {
    let dir = tempdir("missing");
    let (code, v) = consistency(&[CHAR_WIDTH, "--gate"], &[("MUKOZ_SAT_SOLVER", &dir.join("no-such-solver"))]);
    assert_eq!((code, v["data"]["verdict"].as_str(), v["data"]["undecided"][0]["reason"].as_str()), (10, Some("UNDECIDED"), Some("SOLVER_UNAVAILABLE")), "{v:#}");
    let solver = lying_solver(&dir);
    let (code, v) = consistency(&[CHAR_WIDTH, "--gate"], &[("MUKOZ_SAT_SOLVER", &solver), ("MUKOZ_DRAT_CHECKER", Path::new("/usr/bin/false"))]);
    assert_eq!((code, v["data"]["verdict"].as_str(), v["data"]["undecided"][0]["reason"].as_str()), (10, Some("UNDECIDED"), Some("CHECKER_UNAVAILABLE")), "{v:#}");
}

/// An UNSAT answer is never believed: the checker rejects the lying solver's proof of a satisfiable suite.
#[test]
fn a_rejected_proof_is_undecided() {
    if checker().is_none() {
        return;
    }
    let solver = lying_solver(&tempdir("lying"));
    let (code, v) = consistency(&[CURSOR, "--gate"], &[("MUKOZ_SAT_SOLVER", &solver)]);
    let d = &v["data"];
    assert_eq!((code, d["verdict"].as_str(), d["undecided"][0]["reason"].as_str()), (10, Some("UNDECIDED"), Some("CERTIFICATE_REJECTED")), "{d:#}");
}
