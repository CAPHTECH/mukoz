//! ⑩ attestation (docs/08 8.8): the owner signs the exact stdout of `mukoz check` with
//! `ssh-keygen -Y sign -n mukoz-attestation`; a verifier checks the signature and then compares the
//! digests in `scope` with what it will load. ssh-keygen must be on PATH; there is no skip.

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const SUITE: &str = "examples/add64/suite.aarch64.toml";
const ARTIFACT: &str = "fixtures/aarch64/add64.bin";
const NAMESPACE: &str = "mukoz-attestation";
const SIGNER: &str = "owner@mukoz.test";

fn tempdir(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("mukoz-attest-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

/// `mukoz check <suite> --artifact <file> --gate`: the raw stdout bytes and the exit code.
fn check(suite: &str, artifact: &str, store: &Path) -> (Vec<u8>, i32) {
    let out = Command::new(env!("CARGO_BIN_EXE_mukoz"))
        .args(["check", suite, "--artifact", artifact, "--gate", "--store"])
        .arg(store)
        .output()
        .expect("run mukoz");
    (out.stdout, out.status.code().expect("exit code"))
}

fn scope(stdout: &[u8]) -> Value {
    let v: Value = serde_json::from_slice(stdout).unwrap_or_else(|e| panic!("bad json: {e}\n{}", String::from_utf8_lossy(stdout)));
    v["data"]["assessment"].clone()
}

fn ssh_keygen(args: &[&str], stdin: Option<&[u8]>) -> bool {
    let mut child = Command::new("ssh-keygen")
        .args(args)
        .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("ssh-keygen must be on PATH");
    if let Some(b) = stdin {
        child.stdin.take().unwrap().write_all(b).unwrap();
    }
    child.wait().unwrap().success()
}

/// `ssh-keygen -Y verify` of `message` against `sig` with an allowed_signers file.
fn verify(dir: &Path, sig: &Path, message: &[u8]) -> bool {
    let allowed = dir.join("allowed_signers");
    ssh_keygen(&["-Y", "verify", "-f", allowed.to_str().unwrap(), "-I", SIGNER, "-n", NAMESPACE, "-s", sig.to_str().unwrap()], Some(message))
}

fn sha256_hex(b: &[u8]) -> String {
    Sha256::digest(b).iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn signed_check_output_verifies_and_binds_the_artifact_and_contract() {
    let dir = tempdir("sign");
    let (stdout, code) = check(SUITE, ARTIFACT, &dir.join("store"));
    let a = scope(&stdout);
    assert_eq!(a["admission"], "ACCEPT_WITHIN_SCOPE", "{a:#}");
    assert_eq!(code, 0, "--gate exits 0 only for ACCEPT_WITHIN_SCOPE");
    assert_eq!(a["release_authorized"], false);
    let s = &a["scope"];
    for k in ["contract_digest", "binding_digest", "suite_digest"] {
        assert_eq!(s[k].as_str().map(str::len), Some(64), "{k}: {s:#}");
    }
    assert_eq!(s["evaluator"], concat!("mukoz ", env!("CARGO_PKG_VERSION")));
    assert_eq!(s["target"], "aarch64/raw/aapcs64/none");

    // The owner signs the exact bytes of stdout.
    let out = dir.join("check.json");
    std::fs::write(&out, &stdout).unwrap();
    let key = dir.join("owner_ed25519");
    assert!(ssh_keygen(&["-q", "-t", "ed25519", "-N", "", "-C", SIGNER, "-f", key.to_str().unwrap()], None));
    assert!(ssh_keygen(&["-Y", "sign", "-q", "-f", key.to_str().unwrap(), "-n", NAMESPACE, out.to_str().unwrap()], None));
    let sig = dir.join("check.json.sig");
    let pubkey = std::fs::read_to_string(key.with_extension("pub")).unwrap();
    std::fs::write(dir.join("allowed_signers"), format!("{SIGNER} namespaces=\"{NAMESPACE}\" {pubkey}")).unwrap();

    // The verifier: the signature holds over the saved bytes...
    assert!(verify(&dir, &sig, &stdout));
    // ...and fails when any byte of the output changes.
    let mut tampered = stdout.clone();
    let at = tampered.windows(19).position(|w| w == b"ACCEPT_WITHIN_SCOPE").unwrap();
    tampered[at] ^= 0x01;
    assert!(!verify(&dir, &sig, &tampered));
    let mut last = stdout.clone();
    *last.last_mut().unwrap() ^= 0x01;
    assert!(!verify(&dir, &sig, &last));

    // The artifact the verifier will load must hash to scope.artifact.digest; a 1-byte change does not.
    let bytes = std::fs::read(ARTIFACT).unwrap();
    assert_eq!(s["artifact"]["digest"].as_str().unwrap(), sha256_hex(&bytes));
    let mut flipped = bytes.clone();
    flipped[0] ^= 0x01;
    assert_ne!(s["artifact"]["digest"].as_str().unwrap(), sha256_hex(&flipped));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn contract_digest_follows_the_contract_content() {
    let dir = tempdir("contract");
    let ex = std::fs::canonicalize("examples/add64").unwrap();
    for f in ["contract.toml", "binding.aarch64.toml", "suite.aarch64.toml"] {
        std::fs::copy(ex.join(f), dir.join(f)).unwrap();
    }
    let art = std::fs::canonicalize(ARTIFACT).unwrap();
    let suite = dir.join("suite.aarch64.toml");
    let run = |tag: &str| {
        let (stdout, code) = check(suite.to_str().unwrap(), art.to_str().unwrap(), &dir.join(format!("store-{tag}")));
        assert_eq!(code, 0, "{tag}: {}", String::from_utf8_lossy(&stdout));
        scope(&stdout)["scope"].clone()
    };
    let original = run("original");
    let contract = dir.join("contract.toml");
    let text = std::fs::read_to_string(&contract).unwrap();

    // A comment does not change the parsed contract, so the digest stays.
    std::fs::write(&contract, format!("# reviewed\n{text}")).unwrap();
    let commented = run("commented");
    assert_eq!(commented["contract_digest"], original["contract_digest"]);

    // An equivalent but different ensures is a different contract: still ACCEPT, another digest.
    std::fs::write(&contract, text.replace("input.a + input.b", "input.b + input.a")).unwrap();
    let changed = run("changed");
    assert_ne!(changed["contract_digest"], original["contract_digest"], "{changed:#}");
    assert_eq!(changed["binding_digest"], original["binding_digest"]);
    assert_eq!(changed["suite_digest"], original["suite_digest"]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn reject_output_is_not_signed() {
    let dir = tempdir("reject");
    let (stdout, code) = check(SUITE, "fixtures/aarch64/add64_mut_sub.bin", &dir.join("store"));
    assert_eq!(scope(&stdout)["admission"], "REJECT");
    // The procedure signs only after `--gate` exits 0.
    assert_eq!(code, 11);
    let _ = std::fs::remove_dir_all(&dir);
}
