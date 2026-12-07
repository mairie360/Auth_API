//! MAIR-1342: the release profile links with thin LTO, one codegen unit and no symbols, and keeps `panic = unwind`.

const MANIFEST: &str = include_str!("../Cargo.toml");

fn release_profile() -> Vec<&'static str> {
    MANIFEST
        .split("\n[profile.release]\n")
        .nth(1)
        .expect("Cargo.toml has a [profile.release] section")
        .split("\n[")
        .next()
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect()
}

#[test]
fn mair_1342_the_release_profile_enables_lto_one_codegen_unit_and_strip() {
    let profile = release_profile();
    for setting in [
        "opt-level = 3",
        "lto = \"thin\"",
        "codegen-units = 1",
        "strip = true",
    ] {
        assert!(
            profile.contains(&setting),
            "{setting} missing from {profile:?}"
        );
    }
}

#[test]
fn mair_1342_a_panicking_handler_does_not_abort_the_process() {
    assert!(
        !release_profile()
            .iter()
            .any(|line| line.starts_with("panic")),
        "actix answers 500 to a panicking handler only with panic = unwind"
    );
}
