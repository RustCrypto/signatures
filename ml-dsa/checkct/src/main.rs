#![cfg_attr(any(ml_dsa_checkct, ctverify_wasmcop), no_std, no_main)]

#[cfg(ctverify_wasmcop)]
extern crate ctverify_macros as checkct_macros;

#[cfg(any(ml_dsa_checkct, ctverify_wasmcop))]
include!("../driver/src/main.rs");

#[cfg(not(any(ml_dsa_checkct, ctverify_wasmcop)))]
fn main() -> std::process::ExitCode {
    eprintln!("Run `cargo ctverify run --dir ml-dsa` from the workspace root.");
    std::process::ExitCode::FAILURE
}
