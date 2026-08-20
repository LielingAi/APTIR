use wasmtime::*;

/// Test: missing analyze export should fail gracefully
#[test]
fn test_wasm_missing_export() {
    let engine = Engine::default();
    let module = Module::new(&engine, r#"
        (module
            (import "env" "memory" (memory 1))
            (func (export "_start"))
        )
    "#).expect("compile");

    let mut store = Store::new(&engine, ());
    let memory = Memory::new(&mut store, MemoryType::new(1, Some(1))).expect("mem");
    let mut linker = Linker::new(&engine);
    linker.define(&mut store, "env", "memory", memory).expect("link");
    let instance = linker.instantiate(&mut store, &module).expect("instantiate");

    let result = instance.get_typed_func::<(i32, i32), i32>(&mut store, "analyze");
    assert!(result.is_err(), "Should fail without analyze export");
}

/// Test: WASM plugin returns encoded result via ABI convention
#[test]
fn test_wasm_abi_convention() {
    let engine = Engine::default();
    let module = Module::new(&engine, r#"
        (module
            (import "env" "memory" (memory 1))
            (func (export "analyze") (param i32 i32) (result i32)
                ;; Return (64 << 16) | 2 = offset 64, length 2
                i32.const 0x00400002
            )
        )
    "#).expect("compile");

    let mut store = Store::new(&engine, ());
    let memory = Memory::new(&mut store, MemoryType::new(1, Some(1))).expect("mem");
    memory.write(&mut store, 64, b"OK").expect("write");

    let mut linker = Linker::new(&engine);
    linker.define(&mut store, "env", "memory", memory).expect("link");
    let instance = linker.instantiate(&mut store, &module).expect("instantiate");

    let analyze = instance
        .get_typed_func::<(i32, i32), i32>(&mut store, "analyze")
        .expect("get analyze");

    let result = analyze.call(&mut store, (0, 0)).expect("call");

    let len = (result & 0xFFFF) as usize;
    let offset = ((result >> 16) & 0xFFFF) as usize;
    assert_eq!(len, 2);
    assert_eq!(offset, 64);

    let mut bytes = vec![0u8; len];
    memory.read(&store, offset, &mut bytes).expect("read");
    assert_eq!(&bytes, b"OK");
}

/// Test: WASM host handles single-engine flow correctly
#[test]
fn test_wasm_single_engine() {
    let engine = Engine::default();

    let module = Module::new(
        &engine,
        r#"
        (module
            (import "env" "memory" (memory 1))
            (func (export "analyze") (param i32 i32) (result i32)
                i32.const 0x01400003  ;; offset=320, len=3
            )
        )
        "#,
    ).expect("compile");

    let mut store = Store::new(&engine, ());
    let memory = Memory::new(&mut store, MemoryType::new(1, Some(1))).expect("mem");
    memory.write(&mut store, 320, b"YES").expect("write mem");

    let mut linker = Linker::new(&engine);
    linker.define(&mut store, "env", "memory", memory).expect("link");
    let instance = linker.instantiate(&mut store, &module).expect("instantiate");

    let f = instance.get_typed_func::<(i32, i32), i32>(&mut store, "analyze").expect("func");
    let result = f.call(&mut store, (0, 0)).expect("call");

    let len = (result & 0xFFFF) as usize;
    assert_eq!(len, 3);
    let mut out = vec![0u8; len];
    memory.read(&store, 320, &mut out).expect("read");
    assert_eq!(std::str::from_utf8(&out).unwrap(), "YES");
}

/// Test: APTIR wasm_host::run_wasm_plugin with missing file
#[test]
fn test_run_wasm_nonexistent() {
    let r = aptir::plugins::wasm_host::run_wasm_plugin(
        std::path::Path::new("nonexistent.wasm"), "{}",
        &aptir::plugins::wasm_host::WasmPermissions::none(), &[]
    );
    assert!(r.is_err());
}
