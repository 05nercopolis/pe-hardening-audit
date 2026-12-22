//! Raw `WebAssembly` bridge around the audited crate. The only `unsafe` in the repository lives
//! here, in the site build: passing buffers across the module boundary needs raw pointers.

use pe_hardening_audit::{audit_pe_bytes, report_to_sarif};
use serde_json::json;

/// Allocates `len` bytes for the caller to fill. Released by [`scan`] or [`dealloc`].
#[unsafe(no_mangle)]
pub extern "C" fn alloc(len: usize) -> *mut u8 {
    Box::into_raw(vec![0u8; len].into_boxed_slice()).cast()
}

/// Releases a buffer returned by [`alloc`] or [`scan`].
///
/// # Safety
///
/// `ptr` and `len` must describe one live buffer returned by this module.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dealloc(ptr: *mut u8, len: usize) {
    drop(unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len)) });
}

/// Audits `[name bytes][PE bytes]` and returns `(ptr << 32) | len` of a UTF-8 JSON document:
/// `{"json", "sarif"}` with the exact text the CLI prints, or `{"error"}` with its error text.
///
/// # Safety
///
/// `ptr` and `len` must come from [`alloc`]; ownership moves into this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scan(ptr: *mut u8, len: usize, name_len: usize) -> u64 {
    let input = unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len)) };
    let (name, bytes) = input.split_at(name_len.min(len));
    let target = String::from_utf8_lossy(name);

    let out = match audit_pe_bytes(&target, bytes) {
        Ok(report) => json!({
            "json": serde_json::to_string_pretty(&report).unwrap_or_default(),
            "sarif": serde_json::to_string_pretty(&report_to_sarif(&report)).unwrap_or_default(),
        }),
        Err(err) => json!({ "error": err.to_string() }),
    };

    let out = out.to_string().into_bytes().into_boxed_slice();
    let out_len = out.len() as u64;
    let out_ptr = Box::into_raw(out).cast::<u8>() as usize as u64;
    (out_ptr << 32) | out_len
}
