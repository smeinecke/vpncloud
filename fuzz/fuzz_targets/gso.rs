#![no_main]

use libfuzzer_sys::fuzz_target;
use vpncloud::gso::{check_frame, GsoMeta, SplitScratch, GSO_MAX_INNER, GSO_META_LEN};
use vpncloud::payload::udp_gso_span;

fuzz_target!(|data: &[u8]| {
    if let Some(meta) = GsoMeta::read(data) {
        let frame = &data[GSO_META_LEN..];
        let _ = check_frame(&meta, frame, false);
        if let Ok(checked) = check_frame(&meta, frame, true) {
            let mut owned = frame.to_vec();
            let mut scratch = SplitScratch::new();
            let _ = scratch.split(checked, &mut owned);
        }
    }
    let mid = data.len() / 2;
    let pkts = [&data[..mid], &data[mid..]];
    let partials = [None, None];
    let _ = udp_gso_span(&pkts, &partials, GSO_MAX_INNER);
});
