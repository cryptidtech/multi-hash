// SPDX-License-Identifier: Apache-2.0
//! Build script for multi-hash
//!
//! With the `vbare` feature it compiles the BARE schemas of `schemas/vbare`
//! into Rust modules in `OUT_DIR`. Without it the build script does nothing.

/// Compile the BARE schemas of `schemas/vbare` into the Rust modules in
/// `OUT_DIR`, one module per schema folder and version.
///
/// `vbare_compiler::process_schemas` prints its own `cargo:rerun-if-changed`
/// line for the schema directory, so this function adds none.
#[cfg(feature = "vbare")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let schemas = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("schemas")
        .join("vbare");
    vbare_compiler::process_schemas(&schemas)
}

/// Without the `vbare` feature the crate carries no schemas, so the build
/// script does nothing
#[cfg(not(feature = "vbare"))]
fn main() {}
