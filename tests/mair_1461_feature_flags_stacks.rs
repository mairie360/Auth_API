//! Feature flags read at startup (MAIR-1461): `main.rs` reads `FEATURE_FLAGS` once and registers it
//! for every route, and every compose stack turns every feature on for the API under test. The
//! `404` of a disabled feature is tested in `tests/endpoints/mair_1461_feature_flags.rs`.

use std::fs;
use std::path::Path;

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

/// The block of service `name` in a compose file (its lines up to the next service).
fn service<'a>(compose: &'a str, name: &str) -> &'a str {
    let header = format!("\n  {name}:\n");
    let start = compose
        .find(&header)
        .unwrap_or_else(|| panic!("service {name} is missing"));
    let body = &compose[start + header.len()..];
    let end = body
        .match_indices("\n  ")
        .find(|(index, _)| {
            body[index + 3..]
                .chars()
                .next()
                .is_some_and(|c| c != ' ' && c != '#')
        })
        .map_or(body.len(), |(index, _)| index);
    &body[..end]
}

#[test]
fn mair_1461_every_stack_turns_every_feature_on() {
    let mut stacks: Vec<_> = fs::read_dir(root())
        .expect("repository root")
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with("docker-compose") && name.ends_with(".yml"))
        .collect();
    stacks.sort();
    assert!(stacks.len() >= 6, "the stacks are found: {stacks:?}");
    for name in stacks {
        let compose = fs::read_to_string(root().join(&name)).expect("compose file");
        let api = service(&compose, "auth");
        assert!(
            api.lines()
                .filter(|line| !line.trim_start().starts_with('#'))
                .any(|line| line.trim() == "FEATURE_FLAGS: \"*\""),
            "{name}: the `auth` service must get `FEATURE_FLAGS: \"*\"`"
        );
    }
}

#[test]
fn mair_1461_main_reads_the_flags_once_and_shares_them_with_every_route() {
    let main = fs::read_to_string(root().join("src/main.rs")).expect("src/main.rs");
    assert!(main.contains("FeatureFlags::from_env()"));
    assert!(main.contains(".app_data(feature_flags.clone())"));
}
