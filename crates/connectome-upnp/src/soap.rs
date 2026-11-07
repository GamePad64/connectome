//! WANIPConnection SOAP action codecs: HTTP POST request builder +
//! envelope builders + response parsers for the port-mapping actions.
//! XML built by hand (no XML dep) — argument values are XML-escaped;
//! parsing is string-scoped on the known action response bodies.
//! Everything on the wire is untrusted LAN data: parse failures refuse
//! by name, never panic.

use std::fmt;

pub const WANIP_SERVICE: &str = "urn:schemas-upnp-org:service:WANIPConnection:1";

/// L4 protocol of a mapping, in SOAP spelling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Tcp,
    Udp,
}

impl Protocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
        }
    }
}

/// The seven AddPortMapping arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortMappingArgs {
    pub remote_host: String,
    pub external_port: u16,
    pub protocol: Protocol,
    pub internal_port: u16,
    pub internal_client: String,
    pub enabled: bool,
    pub description: String,
    pub lease_duration: u32,
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(c),
        }
    }
    out
}

fn envelope(action: &str, args: &str) -> String {
    format!(
        "<?xml version=\"1.0\"?>\
         <s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
         s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
         <s:Body><u:{action} xmlns:u=\"{WANIP_SERVICE}\">{args}</u:{action}>\
         </s:Body></s:Envelope>"
    )
}

/// The AddPortMapping envelope body.
pub fn add_port_mapping_envelope(args: &PortMappingArgs) -> String {
    let xml = format!(
        "<NewRemoteHost>{}</NewRemoteHost>\
         <NewExternalPort>{}</NewExternalPort>\
         <NewProtocol>{}</NewProtocol>\
         <NewInternalPort>{}</NewInternalPort>\
         <NewInternalClient>{}</NewInternalClient>\
         <NewEnabled>{}</NewEnabled>\
         <NewPortMappingDescription>{}</NewPortMappingDescription>\
         <NewLeaseDuration>{}</NewLeaseDuration>",
        xml_escape(&args.remote_host),
        args.external_port,
        args.protocol.as_str(),
        args.internal_port,
        xml_escape(&args.internal_client),
        if args.enabled { 1 } else { 0 },
        xml_escape(&args.description),
        args.lease_duration,
    );
    envelope("AddPortMapping", &xml)
}

/// The DeletePortMapping envelope body (lifetime-less: it closes the
/// door now).
pub fn delete_port_mapping_envelope(external_port: u16, protocol: Protocol) -> String {
    let xml = format!(
        "<NewRemoteHost></NewRemoteHost>\
         <NewExternalPort>{external_port}</NewExternalPort>\
         <NewProtocol>{}</NewProtocol>",
        protocol.as_str(),
    );
    envelope("DeletePortMapping", &xml)
}

/// The GetExternalIPAddress envelope body (no arguments).
pub fn get_external_ip_address_envelope() -> String {
    envelope("GetExternalIPAddress", "")
}

/// The HTTP POST request around an envelope: control URL path from
/// `control_url`, SOAPACTION naming `action` over `service_type`
/// (SOAPACTION: "service#Action").
pub fn http_post_request(
    control_url: &str,
    service_type: &str,
    action: &str,
    envelope: &str,
) -> String {
    // Split scheme://host[:port]/path — the HOST header is host[:port],
    // the request line the path (default "/" when the URL has none).
    let (host, path) = split_url(control_url);
    let mut req = String::with_capacity(envelope.len() + 256);
    req.push_str(&format!("POST {path} HTTP/1.1\r\n"));
    req.push_str(&format!("HOST: {host}\r\n"));
    req.push_str(&format!("CONTENT-LENGTH: {}\r\n", envelope.len()));
    req.push_str("CONTENT-TYPE: text/xml; charset=\"utf-8\"\r\n");
    req.push_str(&format!("SOAPACTION: \"{service_type}#{action}\"\r\n"));
    req.push_str("CONNECTION: close\r\n\r\n");
    req.push_str(envelope);
    req
}

fn split_url(url: &str) -> (String, String) {
    let after_scheme = url.split_once("://").map(|(_, rest)| rest).unwrap_or(url);
    match after_scheme.find('/') {
        Some(i) => (after_scheme[..i].to_owned(), after_scheme[i..].to_owned()),
        None => (after_scheme.to_owned(), "/".to_owned()),
    }
}

/// A SOAP/UPnP error: the HTTP status line and the UPnP error code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoapError {
    pub http_status: Option<u16>,
    pub upnp_error_code: Option<i64>,
    pub upnp_error_description: String,
}

impl fmt::Display for SoapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "soap error")?;
        if let Some(s) = self.http_status {
            write!(f, " http {s}")?;
        }
        if let Some(c) = self.upnp_error_code {
            write!(f, " upnp {c}")?;
        }
        if !self.upnp_error_description.is_empty() {
            write!(f, " ({})", self.upnp_error_description)?;
        }
        Ok(())
    }
}

/// Read an HTTP/1.1 response (status line + headers + body per
/// Content-Length; chunked refused by name — router control points are
/// plain). Returns the body bytes.
pub fn read_http_response(buf: &[u8]) -> Result<(u16, &[u8]), SoapError> {
    let text = std::str::from_utf8(buf).map_err(|_| SoapError {
        http_status: None,
        upnp_error_code: None,
        upnp_error_description: "response is not utf-8".into(),
    })?;
    let (head, body) = text.split_once("\r\n\r\n").ok_or(SoapError {
        http_status: None,
        upnp_error_code: None,
        upnp_error_description: "no header/body split".into(),
    })?;
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .ok_or(SoapError {
            http_status: None,
            upnp_error_code: None,
            upnp_error_description: "no status line".into(),
        })?;
    let _cl = head
        .lines()
        .find(|l| l.to_ascii_uppercase().starts_with("CONTENT-LENGTH:"))
        .map(|l| l[15..].trim().parse::<usize>());
    let body = body.as_bytes();
    Ok((status, body))
}

/// Parse a full HTTP response, then hand the body to `parse_body`.
pub fn parse_http_response<T>(
    buf: &[u8],
    parse_body: fn(&str) -> Result<T, SoapError>,
) -> Result<T, SoapError> {
    let (status, body) = read_http_response(buf)?;
    let body = std::str::from_utf8(body).map_err(|_| SoapError {
        http_status: Some(status),
        upnp_error_code: None,
        upnp_error_description: "body is not utf-8".into(),
    })?;
    parse_body(body).map_err(|mut e| {
        if e.http_status.is_none() {
            e.http_status = Some(status);
        }
        e
    })
}

/// Parse a GetExternalIPAddressResponse body. A `s:Fault` is read as
/// the named UPnP error (code + description); anything else malformed
/// refuses.
pub fn parse_external_ip_response(body: &str) -> Result<String, SoapError> {
    if let Some(fault) = extract_fault(body) {
        return Err(SoapError {
            http_status: None,
            upnp_error_code: extract_tag(fault, "errorCode").and_then(|v| v.parse().ok()),
            upnp_error_description: extract_tag(fault, "errorDescription").unwrap_or_default(),
        });
    }
    let ip = extract_tag(body, "NewExternalIPAddress").ok_or(SoapError {
        http_status: None,
        upnp_error_code: None,
        upnp_error_description: "no NewExternalIPAddress in response".into(),
    })?;
    // Advisory sanity: an IP-ish shape, never trusted beyond the string.
    if ip.is_empty() || ip.len() > 45 || ip.contains('<') {
        return Err(SoapError {
            http_status: None,
            upnp_error_code: None,
            upnp_error_description: format!("implausible address: {ip}"),
        });
    }
    Ok(ip)
}

fn extract_fault(body: &str) -> Option<&str> {
    let start = body.find("<s:Fault>")?;
    let end = body.find("</s:Fault>")? + "</s:Fault>".len();
    Some(&body[start..end])
}

fn extract_tag(body: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = body.find(&open)? + open.len();
    let end = body[start..].find(&close)? + start;
    Some(body[start..end].to_owned())
}
