//! Embeds the SLEIGH processor specifications under `sleigh/` into the binary.
//! When `--features enterprise` is enabled, files present under `enterprise/sleigh/` override
//! the corresponding base files in `sleigh/`. Also computes `SLEIGH_DIGEST` (FNV-1a 64-bit) over
//! all embedded paths and contents so engine qualification records automatically key on the exact
//! SLEIGH tree.

use std::path::Path;

fn walk(dir: &Path, root: &Path, out: &mut Vec<String>) {
    let mut entries: Vec<_> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().path()).collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            walk(&p, root, out);
        } else if p.parent() != Some(root) {
            out.push(p.strip_prefix(root).unwrap().to_str().unwrap().replace('\\', "/"));
        }
    }
}

fn fnv1a_update(mut h: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

fn main() {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let root = manifest.join("sleigh");
    let ent_root = manifest.join("enterprise").join("sleigh");
    let enterprise = std::env::var_os("CARGO_FEATURE_ENTERPRISE").is_some();
    println!("cargo:rerun-if-changed=sleigh");
    if enterprise {
        if !ent_root.exists() {
            panic!("`--features enterprise` enabled on mukoz-emu-icicle, but `enterprise/sleigh` is missing");
        }
        println!("cargo:rerun-if-changed=enterprise/sleigh");
    }
    let mut files = Vec::new();
    walk(&root, &root, &mut files);
    let mut digest: u64 = 0xcbf2_9ce4_8422_2325;
    let mut src = String::from("pub static FILES: &[(&str, &[u8])] = &[\n");
    for f in files {
        let chosen = if enterprise && ent_root.join(&f).exists() {
            ent_root.join(&f)
        } else {
            root.join(&f)
        };
        let data = std::fs::read(&chosen).unwrap();
        // Path (never contains NUL), NUL, then the length-prefixed contents: no two trees collide by framing.
        digest = fnv1a_update(digest, f.as_bytes());
        digest = fnv1a_update(digest, &[0]);
        digest = fnv1a_update(digest, &(data.len() as u64).to_le_bytes());
        digest = fnv1a_update(digest, &data);
        src.push_str(&format!("    ({f:?}, include_bytes!({chosen:?})),\n"));
    }
    src.push_str("];\n");
    println!("cargo:rustc-env=SLEIGH_DIGEST={digest:016x}");
    println!("cargo:rustc-env=MUKOZ_EDITION={}", if enterprise { "enterprise" } else { "community" });
    std::fs::write(Path::new(&std::env::var("OUT_DIR").unwrap()).join("sleigh_files.rs"), src).unwrap();
}
