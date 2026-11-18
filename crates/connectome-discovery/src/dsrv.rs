//! Discovery server (spec §4.1, "dsrv" role): stateless request/response
//! over any transport — `PUT(announce)` / `GET(id)`. The server checks
//! signature and TTL, stores, rate-limits (hook is plan-5 config). A
//! "thick dsrv" (also participating in the DHT) is the same binary with
//! the DHT role enabled — not a new protocol.

use crate::announce::{self, Announce};
use crate::cache::DiscoveryCache;
use connectome_crypto::hashcite::HashCite;
use dcbor::CBOR;

const TAG_PUT: u64 = 1;
const TAG_GET: u64 = 2;

fn cite_cbor(c: &HashCite) -> CBOR {
    let mut triple = [0u8; 66];
    let n = c.encode(&mut triple).expect("cite fits");
    CBOR::to_byte_string(&triple[..n])
}

/// Encode `PUT(announce)`.
pub fn encode_put(a: &Announce) -> Vec<u8> {
    CBOR::from(vec![CBOR::from(TAG_PUT), CBOR::to_byte_string(a.encode())]).to_cbor_data()
}

/// Encode `GET(id)`.
pub fn encode_get(id: &HashCite) -> Vec<u8> {
    CBOR::from(vec![CBOR::from(TAG_GET), cite_cbor(id)]).to_cbor_data()
}

/// Serve one request: PUT verifies + stores (reply `["ok"]`/`["err",r]`),
/// GET returns every cached announce for the ID. Pure; the transport
/// (unix socket / QUIC listener) wraps it in plan 5.
pub fn handle_request(request: &[u8], cache: &mut DiscoveryCache, now: u64) -> Vec<u8> {
    let arr = match CBOR::try_from_data(request).ok().map(|c| c.try_array()) {
        Some(Ok(a)) => a,
        _ => return err_reply("malformed"),
    };
    if arr.len() != 2 {
        return err_reply("malformed");
    }
    let tag: u64 = match arr[0].clone().try_into() {
        Ok(t) => t,
        Err(_) => return err_reply("malformed"),
    };
    match tag {
        TAG_PUT => {
            let bytes = match arr[1].try_byte_string() {
                Ok(b) => b,
                Err(_) => return err_reply("malformed"),
            };
            let a = match Announce::decode(bytes.as_slice()) {
                Ok(a) => a,
                Err(_) => return err_reply("malformed"),
            };
            if !a.verify() {
                return err_reply("forged");
            }
            match cache.insert(a, crate::Source::Dsrv, now) {
                Ok(()) => ok_reply(),
                Err(crate::cache::CacheError::Expired) => err_reply("expired"),
                Err(_) => err_reply("rejected"),
            }
        }
        TAG_GET => {
            let b = match arr[1].try_byte_string() {
                Ok(b) => b,
                Err(_) => return err_reply("malformed"),
            };
            let id = match HashCite::decode(b.as_slice()) {
                Ok((c, _)) => c,
                Err(_) => return err_reply("malformed"),
            };
            let mut hits: Vec<Announce> = cache.lookup(&id).into_iter().cloned().collect();
            if hits.is_empty() {
                // The realm keyspace (plan 9, spec §5): the same fall-through
                // the DHT FIND_VALUE verb makes — a realm id names a group.
                hits = cache.lookup_by_realm(&id).into_iter().cloned().collect();
            }
            let hits: Vec<CBOR> = hits
                .into_iter()
                .map(|a| CBOR::to_byte_string(a.encode()))
                .collect();
            CBOR::from(hits).to_cbor_data()
        }
        _ => err_reply("unknown"),
    }
}

/// Client-side: parse a GET reply into announces (already server-verified;
/// the client verifies again at cache insert — trust no one, spec §4.0).
pub fn decode_get_reply(reply: &[u8]) -> Vec<Announce> {
    CBOR::try_from_data(reply)
        .ok()
        .and_then(|c| c.try_array().ok())
        .map(|arr| {
            arr.iter()
                .filter_map(|el| {
                    let b = el.try_byte_string().ok()?;
                    Announce::decode(b.as_slice()).ok()
                })
                .collect()
        })
        .unwrap_or_default()
}

fn ok_reply() -> Vec<u8> {
    CBOR::from(vec![CBOR::from("ok")]).to_cbor_data()
}

fn err_reply(reason: &str) -> Vec<u8> {
    CBOR::from(vec![CBOR::from("err"), CBOR::from(reason)]).to_cbor_data()
}

const _: fn(&Announce) -> bool = announce::is_self_consistent;
