use std::collections::HashSet;
use std::fs;
use std::path::Path;

use wasmtime::*;

use crate::core::AptirError;

type Result<T> = std::result::Result<T, AptirError>;
fn map_err(e: impl std::fmt::Display) -> AptirError {
    AptirError::Command(format!("WASM host: {e}"))
}

#[derive(Debug, Clone)]
pub struct WasmPermissions {
    pub read_file: bool,
    pub network: bool,
}

impl WasmPermissions {
    pub fn none() -> Self { Self { read_file: false, network: false } }
    pub fn from_strings(perms: &[String]) -> Self {
        let set: HashSet<&str> = perms.iter().map(|s| s.as_str()).collect();
        Self { read_file: set.contains("read_file"), network: set.contains("network") }
    }
}

#[derive(Debug, Clone)]
pub struct WasmPluginResult {
    pub success: bool,
    pub data: String,
}

pub fn run_wasm_plugin(
    wasm_path: &Path,
    input_json: &str,
    permissions: &WasmPermissions,
    evidence_files: &[(String, Vec<u8>)],
) -> Result<WasmPluginResult> {
    let wasm_bytes = fs::read(wasm_path)?;
    let engine = Engine::default();
    let module = Module::from_binary(&engine, &wasm_bytes).map_err(map_err)?;
    let mut store = Store::new(&engine, ());
    let memory = Memory::new(&mut store, MemoryType::new(2, Some(4))).map_err(map_err)?;
    memory.write(&mut store, 0, input_json.as_bytes()).map_err(map_err)?;

    let mut linker = Linker::new(&engine);
    linker.define(&mut store, "env", "memory", memory.clone()).map_err(map_err)?;

    let perms = permissions.clone();
    let files = evidence_files.to_vec();

    // host_read_file
    {
        let mem = memory.clone();
        let files2 = files.clone();
        let perms2 = perms.clone();
        linker.func_wrap(
            "env", "host_read_file",
            move |mut caller: Caller<'_, ()>, path_ptr: i32, path_len: i32, buf_ptr: i32, buf_cap: i32| -> i32 {
                if !perms2.read_file { return -1; }
                let data = mem.data(&caller);
                let end = (path_ptr as usize + path_len as usize).min(data.len());
                let name = String::from_utf8_lossy(&data[path_ptr as usize..end]);
                for (fname, fdata) in &files2 {
                    if *fname == name.trim() {
                        let n = fdata.len().min(buf_cap as usize);
                        let _ = mem.write(&mut caller, buf_ptr as usize, &fdata[..n]);
                        return n as i32;
                    }
                }
                -2
            },
        ).map_err(map_err)?;
    }

    // host_http_get
    {
        let mem = memory.clone();
        let perms2 = perms.clone();
        linker.func_wrap(
            "env", "host_http_get",
            move |mut caller: Caller<'_, ()>, url_ptr: i32, url_len: i32, buf_ptr: i32, buf_cap: i32| -> i32 {
                if !perms2.network { return -1; }
                let url = {
                    let data = mem.data(&caller);
                    let end = (url_ptr as usize + url_len as usize).min(data.len());
                    String::from_utf8_lossy(&data[url_ptr as usize..end]).trim().to_string()
                };
                match ureq::get(&url).config().timeout_global(Some(std::time::Duration::from_secs(10))).build().call() {
                    Ok(resp) => {
                        let body = resp.into_body().read_to_string().unwrap_or_default();
                        let n = body.len().min(buf_cap as usize);
                        let _ = mem.write(&mut caller, buf_ptr as usize, body[..n].as_bytes());
                        n as i32
                    }
                    Err(_) => -3,
                }
            },
        ).map_err(map_err)?;
    }

    // host_log
    {
        let mem = memory.clone();
        linker.func_wrap(
            "env", "host_log",
            move |caller: Caller<'_, ()>, msg_ptr: i32, msg_len: i32| {
                let data = mem.data(&caller);
                let end = (msg_ptr as usize + msg_len as usize).min(data.len());
                log::info!("[WASM] {}", String::from_utf8_lossy(&data[msg_ptr as usize..end]));
            },
        ).map_err(map_err)?;
    }

    let instance = linker.instantiate(&mut store, &module).map_err(map_err)?;
    let analyze_fn = instance.get_typed_func::<(i32, i32), i32>(&mut store, "analyze").map_err(map_err)?;
    let result = analyze_fn.call(&mut store, (0, input_json.as_bytes().len() as i32)).map_err(map_err)?;

    let out_len = (result & 0xFFFF) as usize;
    let out_offset = ((result >> 16) & 0xFFFF) as usize;
    let mut out_bytes = vec![0u8; out_len.min(65536)];
    memory.read(&store, out_offset, &mut out_bytes).map_err(map_err)?;

    Ok(WasmPluginResult { success: true, data: String::from_utf8_lossy(&out_bytes).to_string() })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_not_found() {
        assert!(run_wasm_plugin(Path::new("x.wasm"), "{}", &WasmPermissions::none(), &[]).is_err());
    }

    #[test]
    fn test_permissions() {
        let p = WasmPermissions::from_strings(&["read_file".into(), "network".into()]);
        assert!(p.read_file && p.network);
        let p = WasmPermissions::from_strings(&[]);
        assert!(!p.read_file && !p.network);
    }
}

