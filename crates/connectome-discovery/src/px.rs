//! Peer exchange (spec §4.1): "who do my peers know" over an open
//! session. Request/response are dCBOR arrays in session stream frames;
//! records travel with their foreign signatures — the responder never
//! re-signs, the requester verifies at cache insert.

use crate::announce::Announce;
use crate::cache::DiscoveryCache;
use connectome_crypto::hashcite::HashCite;
use dcbor::CBOR;

/// Encode a PX request: `[known... , want]` — the IDs we already hold and
/// how many fresh records we want at most.
pub fn encode_request(known: &[HashCite], want: usize) -> Vec<u8> {
    let mut fields: Vec<CBOR> = known.iter().map(cite_cbor).collect();
    fields.push(CBOR::from(want as u64));
    CBOR::from(fields).to_cbor_data()
}

/// Decode a request (responder side).
pub fn decode_request(bytes: &[u8]) -> Option<(Vec<HashCite>, usize)> {
    let arr = CBOR::try_from_data(bytes).ok()?.try_array().ok()?;
    if arr.is_empty() {
        return None;
    }
    let want: u64 = arr.last()?.clone().try_into().ok()?;
    let known = arr[..arr.len() - 1]
        .iter()
        .filter_map(|el| {
            let b = el.try_byte_string().ok()?;
            HashCite::decode(b.as_slice()).map(|(c, _)| c).ok()
        })
        .collect();
    Some((known, want as usize))
}

/// Serve a request from the cache: fresh announces we hold, skipping the
/// IDs the requester already knows, capped at `want`. Pure function —
/// the connection layer frames it.
pub fn respond(request: &[u8], cache: &DiscoveryCache, now: u64) -> Vec<u8> {
    let (known, want) = decode_request(request).unwrap_or_default();
    let known_set: std::collections::HashSet<Vec<u8>> =
        known.iter().map(|k| k.digest_bytes().to_vec()).collect();

    // Collect fresh announces across all cached IDs (linear scan; the
    // cache is small and this is cold path).
    let mut out: Vec<CBOR> = Vec::new();
    'outer: for announces in cache.all() {
        for a in announces {
            if out.len() >= want {
                break 'outer;
            }
            if a.expired(now) {
                continue;
            }
            if known_set.contains(a.crypto_id.digest_bytes()) {
                continue;
            }
            out.push(CBOR::to_byte_string(a.encode()));
        }
    }
    CBOR::from(out).to_cbor_data()
}

/// Parse a response into announces; the CALLER verifies each at cache
/// insert (responder never re-signs — spec §4.1).
pub fn decode_response(bytes: &[u8]) -> Vec<Announce> {
    CBOR::try_from_data(bytes)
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

fn cite_cbor(c: &HashCite) -> CBOR {
    let mut triple = [0u8; 66];
    let n = c.encode(&mut triple).expect("cite fits");
    CBOR::to_byte_string(&triple[..n])
}
