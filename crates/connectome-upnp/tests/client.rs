//! The HTTP-over-TcpStream client against a stub control point: a
//! one-shot TcpListener that reads the POST, answers a canned
//! GetExternalIPAddressResponse. Pins the request framing the client
//! sends and the response path end-to-end.

use connectome_upnp::client;
use connectome_upnp::soap;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const CANNED_RESPONSE: &str = "HTTP/1.1 200 OK\r\n\
CONTENT-TYPE: text/xml; charset=\"utf-8\"\r\n\
SERVER: Linux/1.0 UPnP/1.0 Stub/1\r\n\
CONNECTION: close\r\n\
CONTENT-LENGTH: 331\r\n\
\r\n\
<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body>\
<u:GetExternalIPAddressResponse xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:1\">\
<NewExternalIPAddress>203.0.113.9</NewExternalIPAddress>\
</u:GetExternalIPAddressResponse></s:Body></s:Envelope>";

#[tokio::test]
async fn http_client_posts_and_parses_the_external_ip() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = vec![0u8; 4096];
        let n = sock.read(&mut buf).await.unwrap();
        let request = String::from_utf8_lossy(&buf[..n]).to_string();
        sock.write_all(CANNED_RESPONSE.as_bytes()).await.unwrap();
        request
    });

    let envelope = soap::get_external_ip_address_envelope();
    let ip = client::post(
        addr,
        "/ctl?WANIPConn",
        soap::WANIP_SERVICE,
        "GetExternalIPAddress",
        &envelope,
        soap::parse_external_ip_response,
    )
    .await
    .expect("the stub answers");
    assert_eq!(ip, "203.0.113.9");

    let request = server.await.unwrap();
    assert!(
        request.starts_with("POST /ctl?WANIPConn HTTP/1.1\r\n"),
        "{request}"
    );
    assert!(request.contains(&format!("HOST: {addr}\r\n")));
    assert!(request.contains(
        "SOAPACTION: \"urn:schemas-upnp-org:service:WANIPConnection:1#GetExternalIPAddress\"\r\n"
    ));
}

#[tokio::test]
async fn http_client_names_a_refusal_at_a_dead_control_point() {
    // Nothing listens: connect refused surfaces as a named io error,
    // never a panic.
    let addr = "127.0.0.1:1".parse().unwrap();
    let envelope = soap::get_external_ip_address_envelope();
    let err = client::post(
        addr,
        "/ctl",
        soap::WANIP_SERVICE,
        "GetExternalIPAddress",
        &envelope,
        soap::parse_external_ip_response,
    )
    .await
    .expect_err("dead control point refuses");
    assert!(matches!(err, client::ClientError::Io(_)), "{err:?}");
}
