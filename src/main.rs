//! `mukoz` executable: the CLI lives in the library (`mukoz::cli`).

fn main() {
    std::process::exit(mukoz::cli::main());
}
