#![cfg_attr(ml_dsa_checkct, no_std)]
#![cfg_attr(ml_dsa_checkct, no_main)]

#[cfg(ml_dsa_checkct)]
include!("../driver/src/main.rs");

#[cfg(not(ml_dsa_checkct))]
fn main() -> std::process::ExitCode {
    eprintln!("Run `cargo ctverify run --dir ml-dsa` from the workspace root.");
    std::process::ExitCode::FAILURE
}
