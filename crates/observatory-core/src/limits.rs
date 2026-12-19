//! Resource limits applied to untrusted input.
//!
//! Contract artifacts and specification sections are untrusted. Every parser in
//! the workspace receives bounded input and returns a structured error instead
//! of allocating without limit.

use std::io::Read;

use crate::{ObservatoryError, Result};

/// Maximum size of a WASM artifact read from disk, in bytes (64 MiB).
pub const MAX_WASM_BYTES: usize = 64 * 1024 * 1024;

/// Maximum size of a `contractspecv0` custom section, in bytes (16 MiB).
pub const MAX_SPEC_SECTION_BYTES: usize = 16 * 1024 * 1024;

/// Maximum number of specification entries parsed from a single section.
pub const MAX_SPEC_ENTRIES: usize = 100_000;

/// Maximum number of events loaded from a single fixture.
pub const MAX_EVENTS: usize = 100_000;

/// Maximum size of an event fixture file, in bytes (64 MiB).
pub const MAX_EVENT_FILE_BYTES: usize = 64 * 1024 * 1024;

/// Maximum size of one base64-encoded event topic or data `ScVal` (1 MiB).
pub const MAX_EVENT_XDR_BYTES: usize = 1024 * 1024;

/// Maximum number of custom sections retained in an inspection report.
pub const MAX_CUSTOM_SECTIONS: usize = 4096;

/// Maximum number of imports retained in an inspection report.
pub const MAX_IMPORTS: usize = 100_000;

/// Maximum number of exports retained in an inspection report.
pub const MAX_EXPORTS: usize = 100_000;

/// Maximum number of table details retained in an inspection report.
pub const MAX_TABLES: usize = 4096;

/// Maximum number of data segment summaries retained in an inspection report.
pub const MAX_DATA_SEGMENTS: usize = 100_000;

/// Maximum number of element segment summaries retained in an inspection report.
pub const MAX_ELEMENT_SEGMENTS: usize = 100_000;

/// Read `reader` into memory, failing as soon as more than `limit` bytes arrive.
///
/// Buffering is bounded by `limit` plus one small chunk, so an oversized stream
/// is rejected without reading it to completion. `label` names the input in the
/// error message (for example `stdin (`-`)`).
pub fn read_bounded<R: Read>(mut reader: R, limit: usize, label: &str) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let read = reader.read(&mut chunk).map_err(|error| {
            ObservatoryError::Io(std::io::Error::new(
                error.kind(),
                format!("{label}: {error}"),
            ))
        })?;
        if read == 0 {
            return Ok(bytes);
        }
        if bytes.len().saturating_add(read) > limit {
            return Err(ObservatoryError::invalid(format!(
                "{label} exceeds the {limit} byte limit"
            )));
        }
        bytes.extend_from_slice(&chunk[..read]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_bounded_accepts_exact_limit_and_rejects_above() {
        assert_eq!(read_bounded(&b"abcd"[..], 4, "input").unwrap(), b"abcd");
        let error = read_bounded(&b"abcde"[..], 4, "input").unwrap_err();
        assert!(matches!(error, ObservatoryError::InvalidInput(_)));
        assert!(error.to_string().contains("input exceeds the 4 byte limit"));
    }
}
