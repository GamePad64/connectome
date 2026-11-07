//! WANIPConnection SOAP codecs: envelope shape (POST line, SOAPACTION
//! header, escaped argument values) and response parsing by name.
//! Untrusted LAN data — parse failures refuse by name, never panic.

use connectome_upnp::soap::*;

#[test]
fn add_port_mapping_envelope_carries_all_seven_args() {
    let body = add_port_mapping_envelope(&PortMappingArgs {
        remote_host: String::new(),
        external_port: 62000,
        protocol: Protocol::Udp,
        internal_port: 4242,
        internal_client: "192.168.7.10".into(),
        enabled: true,
        description: "meshveil door".into(),
        lease_duration: 3600,
    });
    assert!(body.contains("<u:AddPortMapping"), "action element: {body}");
    assert!(body.contains("<NewRemoteHost></NewRemoteHost>"));
    assert!(body.contains("<NewExternalPort>62000</NewExternalPort>"));
    assert!(body.contains("<NewProtocol>UDP</NewProtocol>"));
    assert!(body.contains("<NewInternalPort>4242</NewInternalPort>"));
    assert!(body.contains("<NewInternalClient>192.168.7.10</NewInternalClient>"));
    assert!(body.contains("<NewEnabled>1</NewEnabled>"));
    assert!(body.contains("<NewPortMappingDescription>meshveil door</NewPortMappingDescription>"));
    assert!(body.contains("<NewLeaseDuration>3600</NewLeaseDuration>"));
}

#[test]
fn argument_values_are_xml_escaped() {
    let body = add_port_mapping_envelope(&PortMappingArgs {
        remote_host: String::new(),
        external_port: 1,
        protocol: Protocol::Tcp,
        internal_port: 2,
        internal_client: "10.0.0.1".into(),
        enabled: true,
        description: "<script> & \"quotes\"".into(),
        lease_duration: 0,
    });
    assert!(body.contains("&lt;script&gt; &amp; &quot;quotes&quot;"));
    assert!(!body.contains("<script>"));
}

#[test]
fn get_external_ip_envelope_names_the_action() {
    let body = get_external_ip_address_envelope();
    assert!(body.contains("<u:GetExternalIPAddress"));
    assert!(body.contains("xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:1\""));
}

#[test]
fn delete_port_mapping_envelope_closes_the_door() {
    let body = delete_port_mapping_envelope(62000, Protocol::Udp);
    assert!(body.contains("<u:DeletePortMapping"));
    assert!(body.contains("<NewExternalPort>62000</NewExternalPort>"));
    assert!(body.contains("<NewProtocol>UDP</NewProtocol>"));
    assert!(body.contains("<NewRemoteHost></NewRemoteHost>"));
}

#[test]
fn http_request_wraps_the_envelope() {
    let envelope = get_external_ip_address_envelope();
    let req = http_post_request(
        "http://192.0.2.1:5000/ctl?WANIPConn",
        "urn:schemas-upnp-org:service:WANIPConnection:1",
        "GetExternalIPAddress",
        &envelope,
    );
    assert!(req.starts_with("POST /ctl?WANIPConn HTTP/1.1\r\n"));
    assert!(req.contains("HOST: 192.0.2.1:5000\r\n"));
    assert!(req.contains(
        "SOAPACTION: \"urn:schemas-upnp-org:service:WANIPConnection:1#GetExternalIPAddress\"\r\n"
    ));
    assert!(req.contains("CONTENT-TYPE: text/xml; charset=\"utf-8\"\r\n"));
    let body_start = req.find("\r\n\r\n").expect("header/body split");
    assert_eq!(&req[body_start + 4..], envelope);
    // Content-Length matches the envelope's byte length.
    let cl_prefix = "CONTENT-LENGTH: ";
    let cl_line = req
        .lines()
        .find(|l| l.to_ascii_uppercase().starts_with(cl_prefix))
        .expect("content-length present");
    let n: usize = cl_line
        .split(':')
        .nth(1)
        .expect("colon")
        .trim()
        .parse()
        .expect("number");
    assert_eq!(n, envelope.len());
}

#[test]
fn get_external_ip_response_parses_the_address() {
    let body = "\u{feff}<?xml version=\"1.0\"?>\r\n\
<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\r\n\
<s:Body>\r\n\
<u:GetExternalIPAddressResponse \
xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:1\">\r\n\
<NewExternalIPAddress>203.0.113.7</NewExternalIPAddress>\r\n\
</u:GetExternalIPAddressResponse>\r\n\
</s:Body>\r\n</s:Envelope>\r\n";
    let ip = parse_external_ip_response(body).expect("address parses");
    assert_eq!(ip, "203.0.113.7");
}

#[test]
fn soap_fault_refuses_by_name() {
    let body = "<?xml version=\"1.0\"?>\
<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\">\
<s:Body><s:Fault>\
<faultcode>s:Client</faultcode>\
<faultstring>SOAPAction error</faultstring>\
<detail><UPnPError xmlns=\"urn:schemas-upnp-org:control-1-0\">\
<errorCode>718</errorCode>\
<errorDescription>ConflictInMappingEntry</errorDescription>\
</UPnPError></detail>\
</s:Fault></s:Body></s:Envelope>";
    let err = parse_external_ip_response(body).expect_err("fault is an error");
    assert!(
        err.to_string().contains("718"),
        "carries the UPnP code: {err}"
    );
}

#[test]
fn malformed_response_refuses() {
    assert!(parse_external_ip_response("").is_err());
    assert!(parse_external_ip_response("<html>not soap</html>").is_err());
    assert!(parse_external_ip_response("<s:Envelope><s:Body></s:Body></s:Envelope>").is_err());
}

#[test]
fn status_line_of_a_response_is_checked() {
    // 500 with a fault body parses as the fault; 200 with garbage is an
    // error either way — but a 404 without a fault names itself.
    let http404 = b"HTTP/1.1 404 Not Found\r\nSERVER: x\r\n\r\nnothing";
    let err =
        parse_http_response(http404, parse_external_ip_response).expect_err("404 is an error");
    assert!(err.to_string().contains("404"));
}
