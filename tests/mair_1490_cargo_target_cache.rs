//! MAIR-1490: the dependency layer of the production image seeds itself from a BuildKit cache mount.
//!
//! When `Cargo.lock` changes (most Renovate merges), the dependency layer is built again. It starts
//! from the `target/` kept in the cache mount `auth-api-target` (restored by mairie360/CICD
//! `docker-release`, input `cargo_target_cache`), so only the bumped crates are compiled again.
//! The final build stays out of the mount: the binary the runtime stage copies must be in a layer.

use std::path::Path;

const MOUNT: &str =
    "--mount=type=cache,id=auth-api-target,target=/cargo-target-cache,sharing=locked";

/// The `RUN` instructions of the production Dockerfile, line continuations joined.
fn run_instructions() -> Vec<String> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("Dockerfile");
    let content = std::fs::read_to_string(&path).expect("cannot read the Dockerfile");
    let mut instructions = Vec::new();
    let mut current: Option<String> = None;
    for line in content.lines() {
        let line = line.trim();
        if line.starts_with('#') {
            continue;
        }
        let (text, continued) = line
            .strip_suffix('\\')
            .map_or((line, false), |text| (text, true));
        match current.as_mut() {
            Some(instruction) => {
                instruction.push(' ');
                instruction.push_str(text.trim());
            }
            None if text.starts_with("RUN ") => current = Some(text.trim().to_owned()),
            None => {}
        }
        if !continued {
            if let Some(instruction) = current.take() {
                instructions.push(instruction);
            }
        }
    }
    instructions
}

fn position(instruction: &str, needle: &str) -> usize {
    instruction
        .find(needle)
        .unwrap_or_else(|| panic!("`{needle}` is missing from `{instruction}`"))
}

#[test]
fn mair_1490_only_the_dependency_layer_mounts_the_cargo_target_cache() {
    let runs = run_instructions();
    let mounting: Vec<&String> = runs
        .iter()
        .filter(|run| run.contains("/cargo-target-cache"))
        .collect();
    assert_eq!(
        mounting.len(),
        1,
        "exactly one RUN uses the cache mount: {mounting:?}"
    );
    assert!(
        mounting[0].contains(MOUNT),
        "the mount must be `{MOUNT}`: {}",
        mounting[0]
    );
    let builds = runs
        .iter()
        .filter(|run| run.contains("cargo build"))
        .count();
    assert_eq!(builds, 2, "the dependencies, then the service itself");
}

#[test]
fn mair_1490_the_dependency_layer_starts_from_the_mount_and_refreshes_it() {
    let runs = run_instructions();
    let deps = runs
        .iter()
        .find(|run| run.contains(MOUNT))
        .expect("the dependency layer mounts the cache");
    let seed = position(deps, "cp -a /cargo-target-cache/. target/");
    let build = position(deps, "cargo build --release --locked");
    let empty = position(deps, "find /cargo-target-cache -mindepth 1 -delete");
    let back = position(deps, "cp -a target/. /cargo-target-cache/");
    assert!(
        seed < build && build < empty && empty < back,
        "seed, build, then refresh: {deps}"
    );
    let guard = position(deps, "du -sm target");
    assert!(
        guard < back && deps.contains("-le 4096"),
        "the mount stays under 4 GiB: {deps}"
    );
}
