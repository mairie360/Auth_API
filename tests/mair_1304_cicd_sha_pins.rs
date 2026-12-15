//! MAIR-1304: every mairie360/CICD reference (reusable workflow, `cicd_version` input, checkout
//! of the actions) is a full commit SHA with its release tag in a comment: moving a tag of
//! mairie360/CICD can no longer change the code that runs with this repository's secrets.

use std::fs;
use std::path::Path;

fn workflows() -> Vec<(String, String)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join(".github/workflows");
    let mut found: Vec<(String, String)> = fs::read_dir(&dir)
        .unwrap_or_else(|err| panic!("{}: {err}", dir.display()))
        .map(|entry| entry.expect("workflow entry").path())
        .filter(|path| {
            path.extension()
                .is_some_and(|ext| ext == "yml" || ext == "yaml")
        })
        .map(|path| {
            let name = path
                .file_name()
                .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
            let text = fs::read_to_string(&path).unwrap_or_else(|err| panic!("{name}: {err}"));
            (name, text)
        })
        .collect();
    found.sort();
    found
}

fn is_sha(value: &str) -> bool {
    value.len() == 40
        && value
            .chars()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
}

fn is_release_comment(comment: &str) -> bool {
    let Some(version) = comment.trim().strip_prefix("# v") else {
        return false;
    };
    let parts: Vec<&str> = version.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|part| !part.is_empty() && part.chars().all(|c| c.is_ascii_digit()))
}

/// `rest` of a pin line as (value, `# comment`), quotes of the value dropped.
fn split_pin(rest: &str) -> (String, String) {
    let (value, comment) = rest.split_once(" #").map_or((rest, ""), |(v, c)| (v, c));
    (
        value.trim().trim_matches('"').to_owned(),
        format!("#{comment}"),
    )
}

/// Every pin of mairie360/CICD found in a workflow, as (value, comment) pairs. A checkout step is
/// read whole before its `ref` is taken, so the order of `repository` and `ref` does not matter.
fn cicd_pins(text: &str) -> Vec<(String, String)> {
    /// The `ref` of the step that ends, when that step checks out mairie360/CICD.
    fn end_step(
        repository: &mut Option<String>,
        reference: &mut Option<(String, String)>,
    ) -> Option<(String, String)> {
        let pin = reference.take();
        (repository.take().as_deref() == Some("mairie360/CICD"))
            .then_some(pin)
            .flatten()
    }
    let mut pins = Vec::new();
    let mut step_repository: Option<String> = None;
    let mut step_ref: Option<(String, String)> = None;
    for line in text.lines().map(str::trim) {
        let body = if let Some(rest) = line.strip_prefix("- ") {
            pins.extend(end_step(&mut step_repository, &mut step_ref));
            rest.trim()
        } else {
            line
        };
        if let Some(rest) = body.strip_prefix("uses: mairie360/CICD/") {
            pins.push(split_pin(rest.split_once('@').map_or("", |(_, r)| r)));
        } else if let Some(rest) = body.strip_prefix("cicd_version:") {
            pins.push(split_pin(rest));
        } else if let Some(rest) = body.strip_prefix("repository:") {
            step_repository = Some(rest.trim().trim_matches('"').to_owned());
        } else if let Some(rest) = body.strip_prefix("ref:") {
            step_ref = Some(split_pin(rest));
        }
    }
    pins.extend(end_step(&mut step_repository, &mut step_ref));
    pins
}

#[test]
fn mair_1304_every_cicd_reference_is_a_commit_sha_with_its_tag_in_a_comment() {
    let mut seen = 0;
    for (name, text) in workflows() {
        for (value, comment) in cicd_pins(&text) {
            seen += 1;
            assert!(
                is_sha(&value),
                "{name}: mairie360/CICD pinned to `{value}`, not a commit SHA"
            );
            assert!(
                is_release_comment(&comment),
                "{name}: the SHA {value} has no `# vX.Y.Z` comment (got `{comment}`)"
            );
        }
    }
    assert!(seen > 0, "no workflow calls mairie360/CICD");
}

#[test]
fn mair_1304_pin_reader_refuses_tags_and_bare_shas() {
    let sha = "8eb6151f5ac29bcd0c5ec058617e80e5a741ecd0";
    let pins = cicd_pins(&format!(
        "    uses: mairie360/CICD/.github/workflows/x.yml@v5.16.1\n      cicd_version: \"{sha}\"\n"
    ));
    assert_eq!(pins.len(), 2);
    assert!(!is_sha(&pins[0].0), "a tag is not a SHA");
    assert!(
        is_sha(&pins[1].0) && !is_release_comment(&pins[1].1),
        "a bare SHA has no tag"
    );
    let pins = cicd_pins(&format!(
        "      - uses: actions/checkout@x # v7\n        with:\n          repository: mairie360/CICD\n          ref: {sha} # v5.16.1\n"
    ));
    assert_eq!(pins, vec![(sha.to_owned(), "# v5.16.1".to_owned())]);
    // `ref` before `repository`: the mutable tag is still found.
    let pins = cicd_pins(
        "      - uses: actions/checkout@x # v7\n        with:\n          ref: v5.11.0\n          repository: mairie360/CICD\n      - run: true\n",
    );
    assert_eq!(pins, vec![("v5.11.0".to_owned(), "#".to_owned())]);
    // The ref of a checkout of another repository is not a CICD pin.
    let pins = cicd_pins(
        "      - uses: actions/checkout@x # v7\n        with:\n          repository: mairie360/Database\n          ref: main\n",
    );
    assert!(pins.is_empty(), "{pins:?}");
}
