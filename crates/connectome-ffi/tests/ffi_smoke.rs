//! FFI smoke (Review Focus 4): happy path + panic-injection — exported
//! functions never panic across the boundary.

use std::ffi::{CStr, CString};

#[test]
fn node_new_publish_poll_free() {
    let dir = std::env::temp_dir().join(format!("ctm-ffi-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = format!(
        r#"{{"profile_dir": "{}", "profile": "default"}}"#,
        dir.display()
    );
    let cfg_c = CString::new(cfg).unwrap();

    let handle = unsafe { connectome_ffi::ctm_node_new(cfg_c.as_ptr()) };
    assert!(!handle.is_null(), "node created");

    let topic = CString::new("chat").unwrap();
    let payload = b"ffi-payload";
    let rc = unsafe {
        connectome_ffi::ctm_node_publish(handle, topic.as_ptr(), payload.as_ptr(), payload.len())
    };
    assert_eq!(rc, 0);

    // Poll: no events flow yet (no sessions) — null is fine.
    let slot = unsafe { connectome_ffi::ctm_node_poll(handle) };
    if !slot.is_null() {
        unsafe { connectome_ffi::ctm_event_free(slot) };
    }

    unsafe { connectome_ffi::ctm_node_free(handle) };
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn bad_config_returns_null_and_error_value() {
    // Review Focus 4: panic-injection via bad JSON shape.
    let cfg = CString::new("not json at all").unwrap();
    let handle = unsafe { connectome_ffi::ctm_node_new(cfg.as_ptr()) };
    // The minimal parser tolerates the absence of fields → profile_dir
    // missing is the error path: null handle, error slot set.
    assert!(handle.is_null(), "missing profile_dir ⇒ null");
    let err = unsafe { connectome_ffi::ctm_last_error() };
    let msg = unsafe { CStr::from_ptr(err) }
        .to_string_lossy()
        .into_owned();
    assert!(!msg.is_empty(), "error slot carries the reason: {msg}");
}

#[test]
fn null_arguments_are_errors_not_panics() {
    let handle = std::ptr::null_mut();
    let rc = unsafe {
        connectome_ffi::ctm_node_publish(handle, b"t\0".as_ptr().cast(), std::ptr::null(), 0)
    };
    assert_eq!(rc, -1);
    let msg = unsafe { CStr::from_ptr(connectome_ffi::ctm_last_error()) };
    assert!(!msg.to_string_lossy().is_empty());
}
