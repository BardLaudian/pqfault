#![no_main]
use libfuzzer_sys::fuzz_target;
use pqfault_fuzz::{analyze, pcap};

fuzz_target!(|data: &[u8]| {
    let _ = pcap::read(data);
    // The whole pipeline: pcap -> TCP reassembly -> ClientHello -> verdict.
    let _ = analyze::analyze(data);
});
