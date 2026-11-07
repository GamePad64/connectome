//! UPnP IGD (InternetGatewayDevice) for connectome: SSDP discovery
//! (M-SEARCH + NOTIFY parsing), minimal device-description fetch, and
//! WANIPConnection SOAP codecs (AddPortMapping / GetExternalIPAddress /
//! DeletePortMapping / GetGenericPortMappingEntry) over a thin
//! HTTP-over-TcpStream client. Discovery results are untrusted — the
//! control URL is only as honest as the LAN; no credential ever rides
//! this path.

pub mod client;
pub mod soap;
pub mod ssdp;
