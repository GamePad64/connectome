//! Node runtime (spec §6.1): profiles = trust domains; one Node per
//! profile; the daemon hosts several Nodes over one shared endpoint.

pub mod dial;
pub mod endpoint;
pub mod events;
pub mod profile;
pub mod relay_role;
pub mod runtime;
