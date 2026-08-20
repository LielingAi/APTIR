/// Minimal WASM plugin for APTIR.
/// Returns a JSON result string via linear memory.
///
/// Required host function: (import "env" "abort" ...) or use #![no_std]
/// with a custom panic handler.

#![no_std]

use core::panic::PanicInfo;

static OUTPUT: &[u8] = b"{\"plugin\":\"aptir-wasm-example\",\"score\":85,\"threat\":\"medium\"}";

#[no_mangle]
pub extern "C" fn analyze(_ptr: i32, _len: i32) -> i32 {
    let out_ptr = OUTPUT.as_ptr() as usize;
    let out_len = OUTPUT.len();
    // Encode: upper 16 bits = offset within page, lower 16 = length
    // wasmtime provides memory; data is at some offset in that memory
    ((out_ptr as i32) & 0x7FFF_0000u32 as i32) | ((out_len as i32) & 0xFFFF)
        | ((out_ptr as i32 >> 16) << 16)
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    loop {}
}
