//! Replays a `--probe` capture through the loot and gather parsers (protocol research, offline).
//!
//!   cargo run --example replay_probe -- <probe.jsonl> <items.csv>
//!
//! Probe lines are `ts_ms \t in|out \t peer \t hex`; each server connection's bytes are fed
//! in order as one TCP stream (probe files keep arrival order, not sequence numbers).
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};

use sniffer_core::stream::{FlowKey, TcpReassembler};
use sniffer_core::tracker::LootOffsetTracker;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [probe, items] = args.as_slice() else {
        eprintln!("usage: replay_probe <probe.jsonl> <items.csv>");
        std::process::exit(2);
    };
    let names: HashMap<u32, String> = std::fs::read_to_string(items)
        .expect("items.csv")
        .lines()
        .skip(1)
        .filter_map(|l| {
            let (name, id) = l.rsplit_once(',')?;
            Some((id.trim().parse().ok()?, name.trim_matches('"').to_string()))
        })
        .collect();
    let mut tracker = LootOffsetTracker::new(names.keys().copied().collect());
    let mut tcp = TcpReassembler::new();
    let mut seqs: HashMap<String, u32> = HashMap::new();
    let mut totals: HashMap<u32, u64> = HashMap::new();
    let report = |hits: Vec<sniffer_core::parser::LootHit>, ts: &str, totals: &mut HashMap<u32, u64>| {
        for h in hits {
            *totals.entry(h.item_id).or_default() += h.qty as u64;
            println!("{ts}\t{}\t{}", sniffer_core::items::item_name(&names, h.item_id), h.qty);
        }
    };
    for line in std::fs::read_to_string(probe).expect("probe file").lines() {
        let f: Vec<&str> = line.split('\t').collect();
        let [ts, "in", peer, hex] = f.as_slice() else { continue };
        let bytes: Vec<u8> = (0..hex.len() / 2).filter_map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()).collect();
        let (ip, port) = peer.rsplit_once(':').unwrap_or((peer, "0"));
        let key = FlowKey {
            src: ip.parse().unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            src_port: port.parse().unwrap_or(0),
            dst: IpAddr::V4(Ipv4Addr::LOCALHOST),
            dst_port: 1,
        };
        let seq = seqs.entry(peer.to_string()).or_insert(1);
        let now: u64 = ts.parse().unwrap_or(0);
        let hits = tcp.push(&mut tracker, key, *seq, &bytes, false, now);
        *seq = seq.wrapping_add(bytes.len() as u32);
        report(hits, ts, &mut totals);
    }
    report(tcp.flush_all(&mut tracker), "end", &mut totals);
    let mut t: Vec<_> = totals.into_iter().collect();
    t.sort_by_key(|(_, q)| std::cmp::Reverse(*q));
    eprintln!("totals:");
    for (id, q) in t {
        eprintln!("  {:>6} {}", q, sniffer_core::items::item_name(&names, id));
    }
}
