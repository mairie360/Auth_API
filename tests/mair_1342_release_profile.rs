//! MAIR-1342: the release profile links with thin LTO, one codegen unit and no symbols, and keeps `panic = unwind`.

const MANIFEST: &str = include_str!("../Cargo.toml");

/// The `key = value` entries of `[profile.release]`, keys unquoted (`"panic" = …` is `panic`) and values without
/// their trailing comment, so neither a quoted key nor an inline comment can hide a setting.
fn release_profile() -> Vec<(String, String)> {
    let mut in_release = false;
    let mut entries = Vec::new();
    for line in MANIFEST.lines().map(str::trim) {
        if line.starts_with('[') {
            in_release =
                line.trim_start_matches('[').trim_end_matches(']').trim() == "profile.release";
            continue;
        }
        if !in_release || line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .unwrap_or_else(|| panic!("not a `key = value` line in [profile.release]: {line}"));
        let value = value.split_once(" #").map_or(value, |(value, _)| value);
        entries.push((
            key.trim().trim_matches(['"', '\'']).to_owned(),
            value.trim().to_owned(),
        ));
    }
    assert!(
        !entries.is_empty(),
        "Cargo.toml has a [profile.release] section"
    );
    entries
}

fn setting(key: &str) -> Option<String> {
    release_profile()
        .into_iter()
        .find(|(k, _)| k == key)
        .map(|(_, value)| value)
}

#[test]
fn mair_1342_the_release_profile_enables_lto_one_codegen_unit_and_strip() {
    for (key, expected) in [
        ("opt-level", "3"),
        ("lto", "\"thin\""),
        ("codegen-units", "1"),
        ("strip", "true"),
    ] {
        assert_eq!(
            setting(key).as_deref(),
            Some(expected),
            "{key} in {:?}",
            release_profile()
        );
    }
}

#[test]
fn mair_1342_a_panicking_handler_does_not_abort_the_process() {
    assert_eq!(
        setting("panic"),
        None,
        "panic = abort would stop the whole process when one handler panics"
    );
}
