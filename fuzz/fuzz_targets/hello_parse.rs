#![no_main]
use libfuzzer_sys::fuzz_target;
use pqfault_fuzz::hello;

fuzz_target!(|data: &[u8]| {
    if let Ok(ch) = hello::parse(data) {
        // The bookkeeping `proxy` and `analyze` rely on.
        assert!(ch.consumed <= data.len() && ch.wire_bytes <= ch.consumed);
    }
    // Both selections: nothing dropped, everything dropped, and the real one.
    // strip_groups does not interpret every extension, so only demand a parseable result from a parseable input.
    let valid = hello::parse(data).is_ok();
    for drop in [|_: u16| false, |_: u16| true, |g: u16| !hello::legacy_known(g)] {
        if let (true, Ok(out)) = (valid, hello::strip_groups(data, drop)) {
            // A rebuilt hello must still be a valid, single-record ClientHello that is consumed whole.
            let ch = hello::parse(&out).expect("strip_groups produced a ClientHello that does not parse");
            assert_eq!(ch.consumed, out.len());
        }
    }
});
