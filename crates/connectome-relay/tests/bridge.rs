//! Bridge tests (Review Focus 2): datagram routing by session_id —
//! bridge X's payloads never land on bridge Y; unknown ids counted.
//! Splice tested via the relayed-session test (Task 5).

use connectome_frame::relay::RelayDatagram;
use connectome_relay::bridge::{BridgeTable, route_raw};

#[tokio::test]
async fn datagrams_route_by_session_id() {
    let table = BridgeTable::new();
    let (tx_x, mut rx_x) = tokio::sync::mpsc::unbounded_channel();
    let (tx_y, mut rx_y) = tokio::sync::mpsc::unbounded_channel();
    table.register(111, tx_x);
    table.register(222, tx_y);

    let mut unknown: u64 = 0;

    // Wire frame for bridge 111 with payload "x" (header 6 + payload).
    let mut frame = vec![0u8; 6 + 1];
    RelayDatagram::encode(111, b"x", &mut frame).unwrap();
    route_raw(&table, &frame, &mut unknown).unwrap();
    assert_eq!(rx_x.recv().await.unwrap(), b"x");

    // Bridge 222 gets its own payload, not 111's.
    let mut frame2 = vec![0u8; 6 + 1];
    RelayDatagram::encode(222, b"y", &mut frame2).unwrap();
    route_raw(&table, &frame2, &mut unknown).unwrap();
    assert_eq!(rx_y.recv().await.unwrap(), b"y");
    assert!(rx_x.try_recv().is_err(), "no cross-bridge leakage");
}

#[tokio::test]
async fn unknown_session_id_counted_and_dropped() {
    let table = BridgeTable::new();
    let mut unknown: u64 = 0;
    let mut frame = vec![0u8; 6 + 5]; // header 6 + payload "ghost" (5)
    RelayDatagram::encode(999, b"ghost", &mut frame).unwrap();
    assert!(route_raw(&table, &frame, &mut unknown).is_err());
    assert_eq!(unknown, 1, "unknown bridge counted (metric hook)");
}

#[tokio::test]
async fn remove_bridge_stops_routing() {
    let table = BridgeTable::new();
    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
    table.register(5, tx);
    assert_eq!(table.len(), 1);
    assert!(table.remove(5));
    let mut unknown: u64 = 0;
    let mut frame = vec![0u8; 6 + 1];
    RelayDatagram::encode(5, b"z", &mut frame).unwrap();
    assert!(
        route_raw(&table, &frame, &mut unknown).is_err(),
        "removed bridge no longer routes"
    );
}
