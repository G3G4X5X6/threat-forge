# Plugin SDK

## Types
Rule, Import, Export, Analysis and Integration plugins.

## Runtime
Built-in and declarative rules are preferred. Advanced plugins use WASM/WASI and optionally Rhai.

## Manifest
id, name, version, description, author, capabilities, entrypoint, compatibility.

## Host API
Plugins receive configuration defined by Input Contract and obtain data through Host APIs. There is no fixed universal Output Contract; plugins write results through explicit Host APIs.

## Capabilities
model_read, model_write, evidence_write, finding_write, filesystem, network, process. All denied by default.

## Isolation
Plugin cannot directly access database, filesystem, network or process unless explicitly granted. WASM uses capability-oriented host functions.

## Single-file
Built-in plugins/rules can be embedded in the binary. External plugins are optional and live under the data directory.
