//! connectomectl (spec §6.2): thin CLI over the daemon IPC socket.

use clap::{Parser, Subcommand};
use connectomed::ipc_transport;
use std::io::{Read, Write};

#[derive(Parser)]
#[command(name = "connectomectl", about = "Talk to connectomed")]
struct Args {
    /// Config root (socket lives inside).
    /// PathBuf not Display — build the default as a String.
    #[arg(long, default_value_t = default_socket_str())]
    socket: String,

    #[command(subcommand)]
    cmd: Cmd,
}

fn default_socket_str() -> String {
    let base = std::env::var_os("CONNECTOME_DIR")
        .map(std::path::PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".config/connectome"))
        })
        .unwrap_or_default();
    base.join("connectomed.sock").to_string_lossy().into_owned()
}

#[derive(Subcommand)]
enum Cmd {
    /// Daemon + profile status.
    Status,
    /// Peer counts per profile.
    Peers,
    /// Subscribed topics.
    Topics,
    /// Relay bridge metrics.
    RelayStatus,
    /// Dial a peer by 68-char lowercase crypto-ID hex.
    Dial {
        /// Profile name (default: "default").
        #[arg(long, default_value = "default")]
        profile: String,
        /// Target crypto-ID (68 lowercase hex chars).
        crypto_id: String,
    },
    /// Rebuild + sign local announce into the profile cache.
    Announce {
        #[arg(long, default_value = "default")]
        profile: String,
    },
}

fn main() {
    let args = Args::parse();
    let req = match &args.cmd {
        Cmd::Status => simple("status"),
        Cmd::Peers => simple("peers"),
        Cmd::Topics => simple("topics"),
        Cmd::RelayStatus => simple("relay-status"),
        Cmd::Dial { profile, crypto_id } => dcbor::CBOR::from(vec![
            dcbor::CBOR::from("dial"),
            dcbor::CBOR::from(vec![
                dcbor::CBOR::from(profile.as_str()),
                dcbor::CBOR::from(crypto_id.as_str()),
            ]),
        ])
        .to_cbor_data(),
        Cmd::Announce { profile } => dcbor::CBOR::from(vec![
            dcbor::CBOR::from("announce"),
            dcbor::CBOR::from(vec![dcbor::CBOR::from(profile.as_str())]),
        ])
        .to_cbor_data(),
    };

    let mut sock = ipc_transport::connect(std::path::Path::new(&args.socket))
        .unwrap_or_else(|e| panic!("cannot reach daemon at {}: {e}", args.socket));
    sock.write_all(&(req.len() as u32).to_be_bytes()).unwrap();
    sock.write_all(&req).unwrap();
    let mut len = [0u8; 4];
    sock.read_exact(&mut len).unwrap();
    let n = u32::from_be_bytes(len) as usize;
    let mut reply = vec![0u8; n];
    sock.read_exact(&mut reply).unwrap();

    // Human print: decode the reply map.
    let cbor = dcbor::CBOR::try_from_data(reply.as_slice()).expect("reply cbor");
    let map = cbor.try_map().expect("reply map");
    if let Some(v) = map.get::<_, String>("err") {
        println!("error: {v}");
        std::process::exit(1);
    }
    for (k, v) in map.iter() {
        match v.try_text() {
            Ok(s) => println!("{k}: {s}"),
            Err(_) => match u64::try_from(v.clone()) {
                Ok(n) => println!("{k}: {n}"),
                Err(_) => match v.try_array() {
                    Ok(items) => {
                        println!("{k}:");
                        for item in items {
                            if let Ok(t) = item.try_text() {
                                println!("  - {t}");
                            }
                        }
                    }
                    Err(_) => match v.try_map() {
                        Ok(inner) => {
                            println!("{k}:");
                            for (ik, iv) in inner.iter() {
                                if let Ok(t) = iv.try_text() {
                                    println!("  {ik}: {t}");
                                } else if let Ok(n) = u64::try_from(iv.clone()) {
                                    println!("  {ik}: {n}");
                                } else {
                                    println!("  {ik}: ?");
                                }
                            }
                        }
                        Err(_) => println!("{k}: ?"),
                    },
                },
            },
        }
    }
}

fn simple(cmd: &str) -> Vec<u8> {
    dcbor::CBOR::from(vec![dcbor::CBOR::from(cmd), dcbor::CBOR::from(0u64)]).to_cbor_data()
}
