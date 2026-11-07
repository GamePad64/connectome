//! Thin HTTP-over-TcpStream client: one POST to a router control point
//! and the body handed to a SOAP parser. No HTTP dep — router control
//! points are plain one-shot request/response over TCP.

use std::net::SocketAddr;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::soap::{SoapError, parse_http_response};

const MAX_RESPONSE: usize = 64 * 1024;
const RESPONSE_TIMEOUT_MS: u64 = 3000;

#[derive(Debug)]
pub enum ClientError {
    Soap(SoapError),
    Io(std::io::Error),
}

impl From<std::io::Error> for ClientError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<SoapError> for ClientError {
    fn from(e: SoapError) -> Self {
        Self::Soap(e)
    }
}

/// POST one envelope to `addr`, read one response, hand the body to
/// `parse` (a SOAP action parser). Connection: close — the socket ends
/// the response.
pub async fn post<T>(
    addr: SocketAddr,
    path: &str,
    service_type: &str,
    action: &str,
    envelope: &str,
    parse: fn(&str) -> Result<T, SoapError>,
) -> Result<T, ClientError> {
    let mut sock = TcpStream::connect(addr).await?;
    sock.set_nodelay(true).ok();
    // HOST is the bare host[:port]; the request line is the path we
    // were given (not one derived from a synthetic URL).
    let mut request =
        crate::soap::http_post_request(&format!("{}", addr), service_type, action, envelope);
    {
        let after = request.find("\r\n").map(|i| &request[i..]).unwrap_or("");
        request = format!("POST {path} HTTP/1.1{after}");
    }
    sock.write_all(request.as_bytes()).await?;
    let mut buf = Vec::with_capacity(2048);
    let deadline =
        tokio::time::Instant::now() + std::time::Duration::from_millis(RESPONSE_TIMEOUT_MS);
    loop {
        let mut chunk = [0u8; 4096];
        let read = tokio::time::timeout_at(deadline, sock.read(&mut chunk)).await;
        match read {
            Err(_elapsed) => {
                return Err(ClientError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "control point response timeout",
                )));
            }
            Ok(Ok(0)) => break, // closed
            Ok(Ok(n)) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > MAX_RESPONSE {
                    return Err(ClientError::Soap(SoapError {
                        http_status: None,
                        upnp_error_code: None,
                        upnp_error_description: "response exceeds the size bound".into(),
                    }));
                }
                // Header + Content-Length framing: once the full body is
                // in, stop reading (the stub may keep the socket open).
                if complete_response(&buf) {
                    return finish(&buf, parse);
                }
                // No Content-Length understood: read until close.
                continue; // headers not complete yet
            }
            Ok(Err(e)) => return Err(ClientError::Io(e)),
        }
    }
    finish(&buf, parse)
}

/// True when the buffer holds a full HTTP response: headers parsed and
/// the body at least Content-Length bytes (no length understood →
/// never complete; the read loop runs to close).
fn complete_response(buf: &[u8]) -> bool {
    let Ok((_status, body)) = crate::soap::read_http_response(buf) else {
        return false;
    };
    let cl = std::str::from_utf8(buf).ok().and_then(|t| {
        t.split("\r\n\r\n").next().and_then(|head| {
            head.lines()
                .find(|l| l.to_ascii_uppercase().starts_with("CONTENT-LENGTH:"))
                .and_then(|l| l[15..].trim().parse::<usize>().ok())
        })
    });
    match cl {
        Some(cl) => body.len() >= cl,
        None => false,
    }
}

/// Split an accumulated response and hand the body to the SOAP parser.
fn finish<T>(buf: &[u8], parse: fn(&str) -> Result<T, SoapError>) -> Result<T, ClientError> {
    let (status, body) = crate::soap::read_http_response(buf).map_err(ClientError::Soap)?;
    let body = std::str::from_utf8(body).map_err(|_| {
        ClientError::Soap(SoapError {
            http_status: Some(status),
            upnp_error_code: None,
            upnp_error_description: "body is not utf-8".into(),
        })
    })?;
    parse_body_with_status(status, body, parse)
}

fn parse_body_with_status<T>(
    status: u16,
    body: &str,
    parse: fn(&str) -> Result<T, SoapError>,
) -> Result<T, ClientError> {
    parse_http_response(
        format!("HTTP/1.1 {status} X\r\n\r\n{body}").as_bytes(),
        parse,
    )
    .map_err(ClientError::Soap)
}
