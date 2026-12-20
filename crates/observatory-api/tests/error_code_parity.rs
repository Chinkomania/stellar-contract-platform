//! Keeps the API error catalog and both SDK code lists in sync.
//!
//! This test is offline and dependency-free: it reads the checked-in TypeScript
//! source and Rust client source directly, so it does not need Node.js, a C
//! compiler, or a running API server.

use std::collections::{BTreeMap, BTreeSet};

use observatory_api::ERROR_CATALOG;

const TS_ERRORS_SOURCE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../sdks/typescript/src/errors.ts"
));

const RUST_CLIENT_SOURCE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../observatory-client/src/lib.rs"
));

fn extract_quoted_strings(section: &str) -> Vec<String> {
    let mut strings = Vec::new();
    let mut chars = section.chars();
    while let Some(character) = chars.next() {
        if character != '"' {
            continue;
        }
        let mut value = String::new();
        while let Some(next) = chars.next() {
            match next {
                '"' => break,
                '\\' => {
                    if let Some(escaped) = chars.next() {
                        value.push(escaped);
                    }
                }
                other => value.push(other),
            }
        }
        strings.push(value);
    }
    strings
}

fn block_after<'a>(source: &'a str, marker: &str) -> &'a str {
    let start = source
        .find(marker)
        .map(|index| index + marker.len())
        .unwrap_or_else(|| panic!("source marker not found: {marker}"));
    let rest = &source[start..];
    let mut depth = 1usize;
    for (index, character) in rest.char_indices() {
        match character {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return &rest[..index];
                }
            }
            _ => {}
        }
    }
    panic!("block is not closed: {marker}");
}

fn parse_typescript_error_codes(source: &str) -> Vec<String> {
    let marker = "export const API_ERROR_CODES = [";
    let start = source
        .find(marker)
        .map(|index| index + marker.len())
        .expect("TypeScript API_ERROR_CODES array is missing");
    let rest = &source[start..];
    let end = rest
        .find(']')
        .expect("TypeScript API_ERROR_CODES array is not closed");
    extract_quoted_strings(&rest[..end])
}

fn parse_rust_enum_variants(source: &str) -> Vec<String> {
    let block = block_after(source, "pub enum ApiErrorCode {");
    block
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("//") && !line.starts_with("#["))
        .map(|line| {
            line.split([',', '('])
                .next()
                .unwrap_or_default()
                .trim()
                .to_string()
        })
        .filter(|name| !name.is_empty())
        .collect()
}

fn parse_rust_as_str(source: &str) -> BTreeMap<String, String> {
    let block = block_after(source, "pub fn as_str(&self) -> &str {");
    let mut mapping = BTreeMap::new();
    for line in block.lines().map(str::trim) {
        let Some(rest) = line.strip_prefix("ApiErrorCode::") else {
            continue;
        };
        let Some((variant, arm)) = rest.split_once(" => ") else {
            continue;
        };
        let quoted = extract_quoted_strings(arm);
        if let Some(wire) = quoted.first() {
            mapping.insert(variant.trim().to_string(), wire.clone());
        }
    }
    mapping
}

fn parse_rust_from_code(source: &str) -> BTreeMap<String, String> {
    let block = block_after(source, "pub fn from_code(code: &str) -> Self {");
    let mut mapping = BTreeMap::new();
    for line in block.lines().map(str::trim) {
        let quoted = extract_quoted_strings(line);
        let Some(wire) = quoted.first() else {
            continue;
        };
        let Some((_, arm)) = line.split_once(" => ") else {
            continue;
        };
        let Some(variant) = arm.trim().strip_prefix("ApiErrorCode::") else {
            continue;
        };
        mapping.insert(wire.clone(), variant.trim_end_matches(',').to_string());
    }
    mapping
}

fn compare_code_sets(expected: &BTreeSet<String>, actual: &BTreeSet<String>) -> Result<(), String> {
    let missing: Vec<_> = expected.difference(actual).cloned().collect();
    let extra: Vec<_> = actual.difference(expected).cloned().collect();
    if missing.is_empty() && extra.is_empty() {
        Ok(())
    } else {
        Err(format!("missing {missing:?}, unexpected {extra:?}"))
    }
}

fn catalog_codes() -> BTreeSet<String> {
    ERROR_CATALOG
        .iter()
        .map(|entry| entry.code.to_string())
        .collect()
}

fn unique_set(label: &str, codes: &[String]) -> BTreeSet<String> {
    let set: BTreeSet<String> = codes.iter().cloned().collect();
    assert_eq!(codes.len(), set.len(), "{label} contains duplicates");
    set
}

#[test]
fn error_catalog_matches_typescript_and_rust_sdk() {
    let catalog = catalog_codes();

    let ts_codes = parse_typescript_error_codes(TS_ERRORS_SOURCE);
    let ts_set = unique_set("TypeScript API_ERROR_CODES", &ts_codes);
    compare_code_sets(&catalog, &ts_set)
        .unwrap_or_else(|drift| panic!("TypeScript SDK error codes drifted from catalog: {drift}"));

    let as_str = parse_rust_as_str(RUST_CLIENT_SOURCE);
    let as_str_set: BTreeSet<String> = as_str.values().cloned().collect();
    assert_eq!(
        as_str.len(),
        as_str_set.len(),
        "Rust ApiErrorCode::as_str reuses a wire code"
    );
    compare_code_sets(&catalog, &as_str_set)
        .unwrap_or_else(|drift| panic!("Rust SDK error codes drifted from catalog: {drift}"));

    let mut enum_variants = unique_set(
        "Rust ApiErrorCode enum",
        &parse_rust_enum_variants(RUST_CLIENT_SOURCE),
    );
    assert!(
        enum_variants.remove("Other"),
        "Rust ApiErrorCode enum must keep the Other catch-all variant"
    );
    let expected_variants: BTreeSet<String> = as_str.keys().cloned().collect();
    compare_code_sets(&expected_variants, &enum_variants)
        .unwrap_or_else(|drift| panic!("Rust ApiErrorCode enum variants drifted: {drift}"));

    let from_code = parse_rust_from_code(RUST_CLIENT_SOURCE);
    let from_code_set: BTreeSet<String> = from_code.keys().cloned().collect();
    assert_eq!(
        from_code.len(),
        from_code_set.len(),
        "Rust ApiErrorCode::from_code reuses an arm"
    );
    compare_code_sets(&catalog, &from_code_set)
        .unwrap_or_else(|drift| panic!("Rust from_code arms drifted from catalog: {drift}"));

    for (wire, variant) in &from_code {
        assert_ne!(
            variant, "Other",
            "Rust wire code {wire} maps to the Other catch-all"
        );
        let mapped_wire = as_str
            .get(variant)
            .unwrap_or_else(|| panic!("Rust variant {variant} has no as_str arm"));
        assert_eq!(
            mapped_wire, wire,
            "Rust variant {variant} does not round-trip from_code/as_str"
        );
    }
}

#[test]
fn drift_helper_detects_missing_and_extra_codes() {
    let set = |codes: &[&str]| -> BTreeSet<String> {
        codes.iter().map(|code| (*code).to_string()).collect()
    };

    assert!(compare_code_sets(&set(&["a", "b"]), &set(&["b", "a"])).is_ok());

    let missing = compare_code_sets(&set(&["a", "b"]), &set(&["a"])).unwrap_err();
    assert!(missing.contains("missing"), "{missing}");
    assert!(missing.contains("\"b\""), "{missing}");

    let extra = compare_code_sets(&set(&["a"]), &set(&["a", "b"])).unwrap_err();
    assert!(extra.contains("unexpected"), "{extra}");
    assert!(extra.contains("\"b\""), "{extra}");
}

#[test]
fn drift_helper_detects_synthetic_sdk_gap() {
    let catalog = set_of(&["bad_request", "not_acceptable"]);
    let without_new_code = set_of(&["bad_request"]);
    let error = compare_code_sets(&catalog, &without_new_code).unwrap_err();
    assert!(error.contains("not_acceptable"), "{error}");
}

fn set_of(codes: &[&str]) -> BTreeSet<String> {
    codes.iter().map(|code| (*code).to_string()).collect()
}
