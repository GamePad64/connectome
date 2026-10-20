//! Transport tests (unix path on CI): bind → accept ↔ connect → frame
//! echo through the SAME transport the daemon uses.

use connectomed::ipc_transport;
use std::io::{Read, Write};

#[test]
fn bind_accept_connect_frame_echo() {
    let base = std::env::temp_dir().join(format!("ctm-ipc-{}", std::process::id()));
    std::fs::create_dir_all(&base).unwrap();

    let server = ipc_transport::bind(&base).expect("bind");
    let base2 = base.clone();
    let worker = std::thread::spawn(move || {
        let mut stream = server.accept().expect("accept");
        let mut len = [0u8; 4];
        stream.read_exact(&mut len).unwrap();
        let n = u32::from_be_bytes(len) as usize;
        let mut req = vec![0u8; n];
        stream.read_exact(&mut req).unwrap();
        stream.write_all(&len).unwrap();
        stream.write_all(&req).unwrap();
    });

    let mut client = ipc_transport::connect(&base2).expect("connect");
    let req = b"[\"status\",0]";
    client.write_all(&(req.len() as u32).to_be_bytes()).unwrap();
    client.write_all(req).unwrap();
    let mut len = [0u8; 4];
    client.read_exact(&mut len).unwrap();
    let n = u32::from_be_bytes(len) as usize;
    let mut reply = vec![0u8; n];
    client.read_exact(&mut reply).unwrap();
    assert_eq!(reply, req, "framed echo roundtrip through the transport");

    worker.join().unwrap();
    std::fs::remove_dir_all(&base).ok();
}
