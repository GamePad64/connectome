//! Discovery backends the runtime owns (plan Task 7): the mDNS
//! link-local plane and PX peer exchange over live sessions. Each
//! backend is one task holding one liveness unit; every one of them
//! ends only on the runtime's stop word.
pub mod demux;
pub mod dht;
pub mod mdns;
pub mod nat;
pub mod px;
