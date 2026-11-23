//! connectome-runtime: one entry point over the discovery stack.
//! `Runtime` owns the backend tasks (mDNS, PX, DHT, NAT, origin,
//! publisher) behind a single stop word; `Handle` is the clonable
//! front door (publish/lookup/status) that answers even after stop.
//! Embed runs the tasks in-process; attach rides a daemon's
//! discovery IPC; auto picks attach when a daemon answers, embed
//! otherwise (spec §9).

pub mod address;
pub mod attach;
pub mod backends;
pub mod config;
pub mod publisher;
pub mod runtime;
pub mod stun;
