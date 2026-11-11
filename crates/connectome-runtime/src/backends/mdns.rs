//! The mDNS backend: the connectomed block (main.rs's "mDNS poll")
//! moves in. `MdnsDiscovery` is not Send across `.await` and its
//! receiver `recv_timeout` is blocking — the event stream is driven
//! on a blocking thread and forwarded through an mpsc channel (the
//! ruling this task lands); the async task drains the channel into
//! the profile cache as unsigned `Source::Mdns` announces (spec §4.1
//! Option A: mDNS carries no composite key, the record is the
//! instance name + addresses).
//!
//! `mdns: None` means construction already failed at build (quiet
//! degradation decided there): the task ends immediately, releasing
//! its liveness unit — a dead multicast daemon is not a dead runtime.

use connectome_discovery::Source;
use connectome_discovery::announce::Announce;
use connectome_discovery::mdns::MdnsDiscovery;
use connectome_node::endpoint::ProfileRuntime;
use std::sync::Arc;
use tokio::sync::{mpsc, watch};

/// The mDNS insert door (spec §3.3): one site the task's event loop
/// and the policy-gate test both call. Skips the node's own id
/// (self-announcement echo) and any record the admission policy
/// refuses; otherwise inserts as unsigned `Source::Mdns`.
pub fn insert_resolved(rt: &ProfileRuntime, a: Announce, now: u64) {
    let id = rt.crypto_id();
    if a.crypto_id == id {
        return;
    }
    if !rt.policy_allows(&a.crypto_id) {
        return;
    }
    let _ = rt
        .profile
        .cache
        .lock()
        .expect("cache lock")
        .insert(a, Source::Mdns, now);
}

/// Run the mDNS backend. `port` is the QUIC listen port to announce;
/// `mdns` is a pre-built daemon (`None` = degrade quietly).
pub async fn mdns_task(
    rt: Arc<ProfileRuntime>,
    port: u16,
    mdns: Option<MdnsDiscovery>,
    mut stop_rx: watch::Receiver<bool>,
    alive: Arc<std::sync::atomic::AtomicUsize>,
) {
    let _guard = crate::runtime::TaskGuard::new(Arc::clone(&alive));
    let Some(mut mdns) = mdns else {
        // Construction already failed at build — nothing to run.
        return;
    };

    let id = rt.crypto_id();
    if let Err(e) = mdns.register(&id, port, None) {
        eprintln!("connectome-runtime: mdns register failed: {e:?}");
        return;
    }
    let Ok(receiver) = mdns.browse() else {
        eprintln!("connectome-runtime: mdns browse failed");
        return;
    };

    // The daemon's event receiver blocks (`recv_timeout`); drive it
    // on a blocking thread and forward resolved records through an
    // unbounded channel (mDNS event rates are link-local small).
    let (tx, mut rx) = mpsc::unbounded_channel();
    let driver = std::thread::spawn(move || {
        loop {
            match receiver.recv_timeout(std::time::Duration::from_secs(1)) {
                Ok(ev) => {
                    if tx.send(ev).is_err() {
                        // The async half is gone — stop driving.
                        break;
                    }
                }
                Err(_) => {
                    // timeout tick — check for shutdown by channel
                    // closure: a dropped `tx` breaks the loop above
                    // on the next event; a quiet link stays here until
                    // the process reaps the thread. To make shutdown
                    // prompt even on a quiet link, the send-side also
                    // watches for closure of its own clone.
                    if tx.is_closed() {
                        break;
                    }
                }
            }
        }
    });

    loop {
        tokio::select! {
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() {
                    break;
                }
            }
            ev = rx.recv() => {
                match ev {
                    Some(ev) => {
                        if let Some(a) = MdnsDiscovery::record_from_event(&ev) {
                            let now = connectome_node::runtime::now_secs();
                            insert_resolved(&rt, a, now);
                        }
                    }
                    None => break, // driver gone
                }
            }
        }
    }
    // Drop the receive end FIRST: the driver thread's only exit on a
    // quiet link is `tx.is_closed()`, which flips when `rx` is gone.
    // Joining before dropping `rx` would deadlock — the thread waits
    // for the drop, the drop waits (past the function's end) for the
    // join. `join` blocks up to the driver's 1s tick — run it on the
    // blocking pool so this worker stays free.
    drop(rx);
    let _ = tokio::task::spawn_blocking(move || {
        let _ = driver.join();
    })
    .await;
}
