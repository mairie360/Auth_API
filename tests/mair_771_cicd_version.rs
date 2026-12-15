//! MAIR-771: the GDPR controls of mairie360/CICD (`gdpr_contract` on CI, `gdpr_marker` and
//! `gdpr_simulation` on promote-prod) only exist from CICD v4.12.0. This guard fails when a
//! workflow of this repo falls behind that release, or when the workflows disagree on the
//! version they call (the `uses:` ref and `cicd_version` must stay equal, since the actions are
//! checked out at `cicd_version`).

use std::fs;
use std::path::Path;

const MIN_CICD: (u64, u64, u64) = (4, 12, 0);
const WORKFLOWS: [&str; 4] = [
    "cicd.yml",
    "gdpr-pr.yml",
    "promote-staging.yml",
    "promote-prod.yml",
];

fn read_workflow(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(".github/workflows")
        .join(name);
    fs::read_to_string(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

fn parse_version(raw: &str) -> Option<(u64, u64, u64)> {
    let mut parts = raw.strip_prefix('v')?.split('.').map(str::parse::<u64>);
    let version = (
        parts.next()?.ok()?,
        parts.next()?.ok()?,
        parts.next()?.ok()?,
    );
    parts.next().is_none().then_some(version)
}

/// Every CICD reference a workflow names, as (reference, release): the `uses:` refs and the
/// `cicd_version:` inputs. A SHA pin carries its release in its `# vX.Y.Z` comment; a tag pin is
/// its own release.
fn cicd_versions(workflow: &str) -> Vec<(String, String)> {
    let pin = |raw: &str| {
        let (value, comment) = raw.split_once('#').unwrap_or((raw, ""));
        let value = value.trim().trim_matches('"').to_owned();
        let comment = comment.trim();
        let release = if comment.starts_with('v') {
            comment.to_owned()
        } else {
            value.clone()
        };
        (value, release)
    };
    let mut versions = Vec::new();
    for line in workflow.lines().map(str::trim) {
        if let Some(rest) = line.strip_prefix("uses: mairie360/CICD/") {
            versions.push(pin(rest.split_once('@').map_or("", |(_, r)| r)));
        } else if let Some(rest) = line.strip_prefix("cicd_version:") {
            versions.push(pin(rest));
        }
    }
    versions
}

#[test]
fn mair_771_every_workflow_calls_the_same_cicd_release_with_the_gdpr_controls() {
    let mut seen: Vec<(String, (String, String))> = Vec::new();
    for name in WORKFLOWS {
        let versions = cicd_versions(&read_workflow(name));
        assert!(!versions.is_empty(), "{name} does not call mairie360/CICD");
        seen.extend(versions.into_iter().map(|v| (name.to_owned(), v)));
    }
    // The references themselves must match (two SHAs under one tag comment would still be two
    // commits), and so must their releases.
    let (first_ref, first) = seen[0].1.clone();
    for (name, (reference, version)) in &seen {
        assert_eq!(
            reference, &first_ref,
            "{name} pins CICD at {reference}, expected {first_ref} everywhere"
        );
        assert_eq!(
            version, &first,
            "{name} pins CICD {version}, expected {first} everywhere"
        );
    }
    let parsed = parse_version(&first).unwrap_or_else(|| panic!("CICD pin {first} is not vX.Y.Z"));
    assert!(
        parsed >= MIN_CICD,
        "CICD {first} predates v4.12.0: no gdpr_contract, gdpr_marker nor gdpr_simulation"
    );
}

#[test]
fn mair_771_ci_and_prod_promotion_hand_the_ai_review_its_key() {
    for name in ["cicd.yml", "promote-prod.yml"] {
        let workflow = read_workflow(name);
        assert!(
            workflow.contains("ANTHROPIC_REVIEW_API_KEY:"),
            "{name} does not pass ANTHROPIC_REVIEW_API_KEY: the AI part of the GDPR controls is skipped"
        );
    }
}

#[test]
fn mair_771_version_parser_rejects_what_is_not_a_release() {
    assert_eq!(parse_version("v5.2.2"), Some((5, 2, 2)));
    assert!(parse_version("v4.4.3").is_some_and(|v| v < MIN_CICD));
    assert_eq!(parse_version("main"), None);
    assert_eq!(parse_version("v5.2"), None);
    let pair = |reference: &str, release: &str| (reference.to_owned(), release.to_owned());
    assert_eq!(
        cicd_versions("    uses: mairie360/CICD/.github/workflows/x.yml@v5.2.2\n      cicd_version: v5.2.2  # note"),
        vec![pair("v5.2.2", "v5.2.2"), pair("v5.2.2", "v5.2.2")]
    );
    assert_eq!(
        cicd_versions("    uses: mairie360/CICD/.github/workflows/x.yml@0123abc # v5.2.2\n      cicd_version: \"0123abc\" # v5.2.2"),
        vec![pair("0123abc", "v5.2.2"), pair("0123abc", "v5.2.2")]
    );
    // Two commits under the same release comment stay two different references.
    let versions = cicd_versions(
        "    uses: mairie360/CICD/.github/workflows/x.yml@8eb6151 # v5.16.1\n      cicd_version: \"d93c552\" # v5.16.1",
    );
    assert_ne!(versions[0].0, versions[1].0);
    assert_eq!(versions[0].1, versions[1].1);
}
