//! SSDP packet codecs (untrusted input): the M-SEARCH we send is a
//! fixed shape; everything parsed from the wire is advisory — headers
//! are case-insensitive, missing LOCATION or ST refuse by name.

use connectome_upnp::ssdp;

#[test]
fn msearch_packet_has_the_fixed_shape() {
    let p = ssdp::msearch_packet("urn:schemas-upnp-org:device:InternetGatewayDevice:1", 3);
    let lines: Vec<&str> = p.lines().collect();
    assert_eq!(lines[0], "M-SEARCH * HTTP/1.1");
    assert!(
        lines
            .iter()
            .any(|l| l.eq_ignore_ascii_case("HOST: 239.255.255.250:1900"))
    );
    assert!(
        lines
            .iter()
            .any(|l| l.eq_ignore_ascii_case("MAN: \"ssdp:discover\""))
    );
    assert!(lines.iter().any(|l| l.eq_ignore_ascii_case("MX: 3")));
    assert!(lines.iter().any(|l| {
        l.eq_ignore_ascii_case("ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1")
    }));
    // Header block ends with a blank line.
    assert!(p.ends_with("\r\n\r\n"));
}

#[test]
fn search_response_parses_location_and_st() {
    let raw = b"HTTP/1.1 200 OK\r\n\
CACHE-CONTROL: max-age=1800\r\n\
DATE: Tue, 08 Nov 2026 12:00:00 GMT\r\n\
EXT:\r\n\
LOCATION: http://192.0.2.1:5000/rootDesc.xml\r\n\
SERVER: Linux/1.0 UPnP/1.0 Router/2.0\r\n\
ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\
USN: uuid:1234::urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\
\r\n";
    let r = ssdp::parse_response(raw).expect("a well-formed response parses");
    assert_eq!(r.location, "http://192.0.2.1:5000/rootDesc.xml");
    assert_eq!(r.st, "urn:schemas-upnp-org:device:InternetGatewayDevice:1");
    assert_eq!(
        r.usn,
        "uuid:1234::urn:schemas-upnp-org:device:InternetGatewayDevice:1"
    );
}

#[test]
fn header_names_are_case_insensitive_and_order_free() {
    let raw =
        b"HTTP/1.1 200 OK\r\nlocation: http://192.0.2.1:49152/desc\r\nst: upnp:rootdevice\r\n\r\n";
    let r = ssdp::parse_response(raw).expect("lowercase headers parse");
    assert_eq!(r.location, "http://192.0.2.1:49152/desc");
    assert_eq!(r.st, "upnp:rootdevice");
}

#[test]
fn notify_alive_parses_like_a_response() {
    // NOTIFY * HTTP/1.1 carries the same headers (NT instead of ST on
    // some devices — parse accepts either, the caller filters by st).
    let raw = b"NOTIFY * HTTP/1.1\r\n\
HOST: 239.255.255.250:1900\r\n\
CACHE-CONTROL: max-age=1800\r\n\
LOCATION: http://192.0.2.1:5000/rootDesc.xml\r\n\
NT: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\
NTS: ssdp:alive\r\n\
USN: uuid:1234::urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\
\r\n";
    let r = ssdp::parse_response(raw).expect("NOTIFY parses");
    assert_eq!(r.st, "urn:schemas-upnp-org:device:InternetGatewayDevice:1");
    assert_eq!(r.location, "http://192.0.2.1:5000/rootDesc.xml");
}

#[test]
fn missing_location_refuses() {
    let raw = b"HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\nUSN: uuid:x\r\n\r\n";
    assert!(ssdp::parse_response(raw).is_none());
}

#[test]
fn garbage_refuses() {
    assert!(ssdp::parse_response(b"\x00\xffnot-http").is_none());
    assert!(ssdp::parse_response(b"").is_none());
}

#[test]
fn oversized_packet_refuses() {
    let big = vec![b'a'; 200_000];
    assert!(ssdp::parse_response(&big).is_none());
}
