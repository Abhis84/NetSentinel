//! NetSentinel multi-core packet parser & flow aggregator (PyO3 + etherparse + crossbeam-channel).
//!
//! Build into the active Python venv with:
//!   cd rust_core && maturin develop --release
//!
//! Exposes `parse_ethernet_frame(raw_bytes)` and `compute_entropy(text)` plus parallel
//! canonical 5-tuple flow hashing across all CPU cores.

use crossbeam_channel::unbounded;
use etherparse::{InternetSlice, SlicedPacket, TransportSlice};
use pyo3::prelude::*;
use pyo3::types::PyDict;
use std::collections::HashMap;
use std::thread;

fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    let bytes = s.as_bytes();
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut ent = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            ent -= p * p.log2();
        }
    }
    (ent * 10000.0).round() / 10000.0
}

fn canonical_5tuple_hash(src: &str, dst: &str, sport: u16, dport: u16, proto: u8) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    if src <= dst {
        src.hash(&mut h);
        dst.hash(&mut h);
        sport.hash(&mut h);
        dport.hash(&mut h);
    } else {
        dst.hash(&mut h);
        src.hash(&mut h);
        dport.hash(&mut h);
        sport.hash(&mut h);
    }
    proto.hash(&mut h);
    h.finish()
}

#[pyfunction]
fn compute_entropy(text: &str) -> f64 {
    shannon_entropy(text)
}

#[pyfunction]
fn parse_ethernet_frame<'py>(py: Python<'py>, data: &[u8]) -> PyResult<Bound<'py, PyDict>> {
    let out = PyDict::new_bound(py);
    let sliced = match SlicedPacket::from_ethernet(data) {
        Ok(s) => s,
        Err(_) => {
            out.set_item("valid", false)?;
            return Ok(out);
        }
    };
    out.set_item("valid", true)?;
    out.set_item("length", data.len())?;

    let (src_ip, dst_ip) = match sliced.net {
        Some(InternetSlice::Ipv4(ip4)) => (
            ip4.header().source_addr().to_string(),
            ip4.header().destination_addr().to_string(),
        ),
        Some(InternetSlice::Ipv6(ip6)) => (
            ip6.header().source_addr().to_string(),
            ip6.header().destination_addr().to_string(),
        ),
        _ => (String::new(), String::new()),
    };

    let (proto_num, proto_name, sport, dport, flags) = match sliced.transport {
        Some(TransportSlice::Tcp(tcp)) => {
            let mut f = String::new();
            if tcp.fin() { f.push('F'); }
            if tcp.syn() { f.push('S'); }
            if tcp.rst() { f.push('R'); }
            if tcp.psh() { f.push('P'); }
            if tcp.ack() { f.push('A'); }
            (6u8, "TCP", tcp.source_port(), tcp.destination_port(), f)
        }
        Some(TransportSlice::Udp(udp)) => (17u8, "UDP", udp.source_port(), udp.destination_port(), String::new()),
        Some(TransportSlice::Icmpv4(_)) => (1u8, "ICMP", 0u16, 0u16, String::new()),
        _ => (0u8, "Other", 0u16, 0u16, String::new()),
    };

    let flow_hash = canonical_5tuple_hash(&src_ip, &dst_ip, sport, dport, proto_num);
    out.set_item("src_ip", src_ip)?;
    out.set_item("dst_ip", dst_ip)?;
    out.set_item("src_port", sport)?;
    out.set_item("dst_port", dport)?;
    out.set_item("proto", proto_name)?;
    out.set_item("tcp_flags", flags)?;
    out.set_item("flow_hash", flow_hash)?;
    Ok(out)
}

#[pyfunction]
fn aggregate_flows_parallel(frames: Vec<Vec<u8>>, workers: usize) -> PyResult<usize> {
    let n_workers = workers.max(1).min(num_cpus_fallback());
    let mut senders = Vec::with_capacity(n_workers);
    let mut handles = Vec::with_capacity(n_workers);

    for _ in 0..n_workers {
        let (tx, rx) = unbounded::<(u64, usize)>();
        senders.push(tx);
        handles.push(thread::spawn(move || {
            let mut map: HashMap<u64, (u64, u64)> = HashMap::new();
            for (hash, len) in rx {
                let entry = map.entry(hash).or_insert((0, 0));
                entry.0 += 1;
                entry.1 += len as u64;
            }
            map.len()
        }));
    }

    for raw in frames {
        if let Ok(sliced) = SlicedPacket::from_ethernet(&raw) {
            let (s, d) = match sliced.net {
                Some(InternetSlice::Ipv4(ip4)) => (ip4.header().source_addr().to_string(), ip4.header().destination_addr().to_string()),
                _ => continue,
            };
            let h = canonical_5tuple_hash(&s, &d, 0, 0, 6);
            let shard = (h as usize) % n_workers;
            let _ = senders[shard].send((h, raw.len()));
        }
    }
    drop(senders);
    let total_flows: usize = handles.into_iter().filter_map(|h| h.join().ok()).sum();
    Ok(total_flows)
}

fn num_cpus_fallback() -> usize {
    thread::available_parallelism().map(|n| n.get()).unwrap_or(4)
}

#[pymodule]
fn netsentinel_core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(compute_entropy, m)?)?;
    m.add_function(wrap_pyfunction!(parse_ethernet_frame, m)?)?;
    m.add_function(wrap_pyfunction!(aggregate_flows_parallel, m)?)?;
    Ok(())
}
