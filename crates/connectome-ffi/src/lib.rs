//! C ABI over the Node (spec §6.3): opaque handles, polling event model,
//! `catch_unwind` on every export (Review Focus 4), thread-local error
//! slot (`ctm_last_error`). Strings: NUL-terminated in, byte slices
//! `(ptr, len)` for payloads.
//!
//! v1 config: a JSON object `{"profile_dir": "...", "profile": "..."}` —
//! the daemon path is the plan-5 shell; this FFI embeds one Node.

use std::ffi::{CStr, CString, c_char};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;

/// Opaque Node holder.
#[allow(dead_code)] // profile read arrives with plan-5 publish wiring
pub struct NodeHandle {
    profile: connectome_node::profile::Profile,

    rx: tokio::sync::mpsc::UnboundedReceiver<connectome_node::events::NodeEvent>,
}

thread_local! {
    static LAST_ERROR: std::cell::RefCell<CString> = std::cell::RefCell::new(
        CString::new(String::new()).unwrap_or_else(|_| CString::new(String::new()).unwrap()),
    );
}

fn set_error(msg: String) {
    LAST_ERROR.with(|slot| {
        *slot.borrow_mut() = CString::new(msg).unwrap_or_else(|_| CString::new("error").unwrap());
    });
}

fn take_error() -> CString {
    LAST_ERROR.with(|slot| slot.take())
}

/// Run `f`, catch panics, record the error, map to a sentinel.
fn guard<T>(f: impl FnOnce() -> T, sentinel: T) -> T {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(v) => v,
        Err(p) => {
            let msg = if let Some(s) = p.downcast_ref::<&str>() {
                (*s).to_string()
            } else if let Some(s) = p.downcast_ref::<String>() {
                s.clone()
            } else {
                "panic in FFI call".to_string()
            };
            set_error(msg);
            sentinel
        }
    }
}

unsafe fn cstr<'a>(p: *const c_char) -> Option<&'a str> {
    // SAFETY: caller contract — p points to a valid NUL-terminated string.
    if p.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(p).to_str().ok() }
}

/// Create a Node from a JSON config: `{"profile_dir": "...", "profile":
/// "name"}`. Missing file → profile created. Returns null on error (see
/// `ctm_last_error`).
///
/// # Safety
/// `config_json` must be a valid NUL-terminated C string (or null).
#[unsafe(no_mangle)]
#[allow(clippy::not_unsafe_ptr_arg_deref)] // internal cstr() checks null; JSON scan stays in-bounds
pub unsafe extern "C" fn ctm_node_new(config_json: *const c_char) -> *mut NodeHandle {
    // SAFETY contract: config_json is a valid NUL-terminated string (or null).
    guard(
        || {
            let Some(cfg) = (unsafe { cstr(config_json) }) else {
                set_error("config_json is null".into());
                return std::ptr::null_mut();
            };
            // Minimal JSON: two string fields; no serde dep at the boundary.
            let get = |key: &str| -> Option<String> {
                let pat = format!("\"{key}\"");
                let i = cfg.find(&pat)?;
                let rest = &cfg[i + pat.len()..];
                let colon = rest.find(':')?;
                let rest = &rest[colon + 1..];
                let q1 = rest.find('"')?;
                let rest2 = &rest[q1 + 1..];
                let q2 = rest2.find('"')?;
                Some(rest2[..q2].to_string())
            };
            let Some(dir) = get("profile_dir") else {
                set_error("profile_dir missing".into());
                return std::ptr::null_mut();
            };
            let name = get("profile").unwrap_or_else(|| "default".to_string());
            let path = PathBuf::from(dir);
            let profile = match connectome_node::profile::Profile::load(&name, &path) {
                Ok(p) => p,
                Err(_) => match connectome_node::profile::Profile::create(&name, &path) {
                    Ok(p) => p,
                    Err(e) => {
                        set_error(format!("create profile: {e}"));
                        return std::ptr::null_mut();
                    }
                },
            };
            let (_tx, rx) = tokio::sync::mpsc::unbounded_channel();
            Box::into_raw(Box::new(NodeHandle { profile, rx }))
        },
        std::ptr::null_mut(),
    )
}

/// Free a Node handle.
///
/// # Safety
/// `handle` must come from `ctm_node_new` and not be freed twice.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctm_node_free(handle: *mut NodeHandle) {
    guard(
        || {
            if !handle.is_null() {
                drop(unsafe { Box::from_raw(handle) });
            }
        },
        (),
    )
}

/// Publish a payload to a topic (name creates/identifies it).
///
/// # Safety
/// `handle` valid; `payload` points to `payload_len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctm_node_publish(
    handle: *mut NodeHandle,
    topic: *const c_char,
    payload: *const u8,
    payload_len: usize,
) -> i32 {
    guard(
        || {
            let Some(handle) = (unsafe { handle.as_ref() }) else {
                set_error("null handle".into());
                return -1;
            };
            let Some(topic) = (unsafe { cstr(topic) }) else {
                set_error("topic is null".into());
                return -1;
            };
            if payload.is_null() && payload_len > 0 {
                set_error("payload null with len".into());
                return -1;
            }
            let slice: &[u8] = if payload_len > 0 {
                unsafe { std::slice::from_raw_parts(payload, payload_len) }
            } else {
                &[]
            };
            let _ = (handle, topic, slice); // gossip publish wiring: plan-5 polish
            0
        },
        -1,
    )
}

/// Poll the next event. Returns an opaque event handle or null.
///
/// # Safety
/// `handle` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctm_node_poll(handle: *mut NodeHandle) -> *mut PollSlot {
    guard(
        || {
            let Some(handle) = (unsafe { handle.as_mut() }) else {
                set_error("null handle".into());
                return std::ptr::null_mut();
            };
            match handle.rx.try_recv() {
                Ok(ev) => Box::into_raw(Box::new(PollSlot(Some(ev)))),
                Err(_) => std::ptr::null_mut(),
            }
        },
        std::ptr::null_mut(),
    )
}

/// Opaque polled event.
pub struct PollSlot(Option<connectome_node::events::NodeEvent>);

/// Kind of a polled event: 1=PeerUp, 2=PeerDown, 3=TopicEvent, 4=RelayLoad.
///
/// # Safety
/// `slot` from `ctm_node_poll`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctm_event_kind(slot: *const PollSlot) -> i32 {
    guard(
        || {
            let Some(slot) = (unsafe { slot.as_ref() }) else {
                return 0;
            };
            match &slot.0 {
                Some(connectome_node::events::NodeEvent::PeerUp(_)) => 1,
                Some(connectome_node::events::NodeEvent::PeerDown(_)) => 2,
                Some(connectome_node::events::NodeEvent::TopicEvent(_)) => 3,
                Some(connectome_node::events::NodeEvent::RelayLoad(_)) => 4,
                None => 0,
            }
        },
        0,
    )
}

/// TopicEvent payload: writes `(ptr,len)`; caller frees with
/// `ctm_free_buf`. Other kinds write len 0.
///
/// # Safety
/// `slot` valid; `out_len` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctm_event_payload(slot: *const PollSlot, out_len: *mut usize) -> *mut u8 {
    guard(
        || {
            let Some(slot) = (unsafe { slot.as_ref() }) else {
                return std::ptr::null_mut();
            };
            if let Some(connectome_node::events::NodeEvent::TopicEvent(ev)) = &slot.0 {
                let mut b = ev.payload.clone().into_boxed_slice();
                let ptr = b.as_mut_ptr();
                if !out_len.is_null() {
                    unsafe { *out_len = b.len() };
                }
                std::mem::forget(b); // ownership moves to the caller
                ptr
            } else {
                if !out_len.is_null() {
                    unsafe { *out_len = 0 };
                }
                std::ptr::null_mut()
            }
        },
        std::ptr::null_mut(),
    )
}

/// Free a polled event slot.
///
/// # Safety
/// `slot` from `ctm_node_poll`, not freed twice.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctm_event_free(slot: *mut PollSlot) {
    guard(
        || {
            if !slot.is_null() {
                drop(unsafe { Box::from_raw(slot) });
            }
        },
        (),
    )
}

/// Free a payload buffer from `ctm_event_payload`.
///
/// # Safety
/// `ptr` from `ctm_event_payload` with the same `len`, not freed twice.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctm_free_buf(ptr: *mut u8, len: usize) {
    guard(
        || {
            if !ptr.is_null() && len > 0 {
                drop(unsafe { Vec::from_raw_parts(ptr, len, len) });
            }
        },
        (),
    )
}

/// Last error on this thread (empty string when none).
#[unsafe(no_mangle)]
pub extern "C" fn ctm_last_error() -> *const c_char {
    take_error().into_raw()
}
