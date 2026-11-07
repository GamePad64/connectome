//! SSDP: M-SEARCH packet builder + response/NOTIFY parsing. Untrusted
//! input: every header parsed from the wire is advisory — the LOCATION
//! URL is only a hint the caller must treat as untrusted LAN data.

/// What a search reply (or NOTIFY alive) told us about a device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchTarget {
    /// Service/type line (ST, or NT on NOTIFY).
    pub st: String,
    /// Device description URL — the only door to the control point.
    pub location: String,
    /// Unique service name; empty when the sender omitted it.
    pub usn: String,
}

/// Maximum packet we accept off the wire: SSDP datagrams are small;
/// anything bigger is garbage or an attack shape.
const MAX_PACKET: usize = 8 * 1024;

/// The M-SEARCH datagram for one search target. `mx_secs` bounds the
/// responder's delay window.
pub fn msearch_packet(st: &str, mx_secs: u8) -> String {
    format!(
        "M-SEARCH * HTTP/1.1\r\n\
         HOST: 239.255.255.250:1900\r\n\
         MAN: \"ssdp:discover\"\r\n\
         MX: {mx_secs}\r\n\
         ST: {st}\r\n\
         \r\n"
    )
}

/// Parse an SSDP search response or NOTIFY packet. Header names are
/// case-insensitive; `ST` and `NT` are accepted interchangeably (the
/// caller filters by value). Refuses anything without the three fields
/// we need, non-HTTP shapes, and oversized packets.
pub fn parse_response(packet: &[u8]) -> Option<SearchTarget> {
    if packet.len() > MAX_PACKET {
        return None;
    }
    let text = std::str::from_utf8(packet).ok()?;
    let mut lines = text.split("\r\n");
    let start = lines.next()?;
    if !(start.starts_with("HTTP/1.1 ")
        || start.starts_with("NOTIFY ")
        || start.starts_with("M-SEARCH "))
    {
        return None;
    }
    let mut st = None;
    let mut location = None;
    let mut usn = None;
    for line in lines {
        if line.is_empty() {
            break;
        }
        let (name, value) = line.split_once(':')?;
        let name = name.trim().to_ascii_uppercase();
        let value = value.trim();
        match name.as_str() {
            "ST" | "NT" => st = Some(value.to_owned()),
            "LOCATION" => location = Some(value.to_owned()),
            "USN" => usn = Some(value.to_owned()),
            _ => {}
        }
    }
    Some(SearchTarget {
        st: st?,
        location: location?,
        usn: usn.unwrap_or_default(),
    })
}
