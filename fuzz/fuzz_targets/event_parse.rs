#![no_main]

use libfuzzer_sys::fuzz_target;
use observatory_core::limits::MAX_EVENT_XDR_BYTES;
use observatory_events::{filter, parse_contract_event_xdr, EventFilter};

// Enough headroom for the ContractEvent envelope around a single bounded ScVal.
const MAX_INPUT_BYTES: usize = MAX_EVENT_XDR_BYTES + 4096;

fuzz_target!(|data: &[u8]| {
    let bounded = &data[..data.len().min(MAX_INPUT_BYTES)];
    // ContractEvent XDR input is ASCII base64; reject non-UTF-8 without printing it.
    let Ok(encoded) = std::str::from_utf8(bounded) else {
        return;
    };
    let Ok(record) = parse_contract_event_xdr(encoded) else {
        return;
    };
    let records = [record];
    let event_filter = EventFilter {
        contract: Some("CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".to_string()),
        topic: Some(observatory_events::TopicFilter::parse("transfer").unwrap()),
        event_type: Some("contract".to_string()),
        from_ledger: None,
        to_ledger: None,
        limit: Some(10),
    };
    let _ = filter(&records, &event_filter);
});
