//! The WASM snippet of the README. Rustdoc cannot compile it there: the
//! README doc tests build without the feature `wasm-functions`. The test
//! `doc_snippets` checks that each line of the snippet is in this file.

#![cfg(feature = "wasm-functions")]
#![allow(clippy::unwrap_used)]

use std::time::Duration;

use san_mateo::wasm::{WasmCapability, WasmHost, WasmSync};
use san_mateo::{Registry, SyncSpec};

fn wasm_registry(spec: SyncSpec, bytes: &[u8]) -> san_mateo::Result<Registry> {
    let host = WasmHost::new();
    let module = host.load(bytes)?;
    Ok(Registry::new().sync(
        WasmSync::new(spec, module).capabilities(&[WasmCapability::Proxy, WasmCapability::Records]),
    ))
}

fn spec() -> SyncSpec {
    SyncSpec {
        name: "contacts".into(),
        integration: "crm".into(),
        models: vec!["Contact".into()],
        frequency: Duration::from_secs(3_600),
        auto_start: false,
    }
}

#[test]
fn the_readme_snippet_loads_a_module() {
    let module = wat::parse_str("(module)").unwrap();
    assert!(wasm_registry(spec(), &module).is_ok());
}

#[test]
fn the_readme_snippet_refuses_bytes_that_are_not_wasm() {
    assert!(wasm_registry(spec(), b"not wasm").is_err());
}
