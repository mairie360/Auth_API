//! MAIR-1406: the ZAP and k6 gates run module by module (`tests/modules.json`), one matrix job per
//! module in the staging promotion of mairie360/CICD. These tests guard, without Docker:
//!
//! - the partition: every operation of the published contract belongs to exactly one module (the
//!   longest path prefix wins), every module owns operations and every prefix is used, so the
//!   union of the module passes still covers the whole contract;
//! - the narrowing the ZAP container applies (`tests/zap/module_spec.py`, run with `python3`): the
//!   specs it writes for the modules are disjoint and add up to the whole contract;
//! - `scripts/test-modules.sh <zap|k6>`: one `[a-z0-9-]+` name per line, the modules of
//!   `tests/modules.json`, nothing written in the tree;
//! - `TEST_MODULES`: `security_test.sh` and `performance_test.sh` (`TEST_MODULES_DRY_RUN=1`, which
//!   stops before Docker) run exactly the modules named, every module in a row when it is unset,
//!   empty or `all`, and refuse an unknown name.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use auth_api::endpoints::swagger::ApiDoc;
use utoipa::OpenApi;

const SCRIPTS: [&str; 2] = ["security_test.sh", "performance_test.sh"];

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

/// Module name to path prefixes, as `tests/modules.json` declares them.
fn ownership() -> BTreeMap<String, Vec<String>> {
    let raw =
        std::fs::read_to_string(root().join("tests/modules.json")).expect("tests/modules.json");
    serde_json::from_str(&raw).expect("tests/modules.json maps module names to path prefixes")
}

/// The contract served at `/api-docs/openapi.json`, the one the ZAP and k6 stacks narrow.
fn contract() -> serde_json::Value {
    serde_json::to_value(ApiDoc::openapi()).expect("serialisable contract")
}

fn contract_paths() -> BTreeSet<String> {
    contract()["paths"]
        .as_object()
        .expect("paths")
        .keys()
        .cloned()
        .collect()
}

fn prefix_matches(path: &str, prefix: &str) -> bool {
    path == prefix || path.starts_with(&format!("{}/", prefix.trim_end_matches('/')))
}

/// The module and prefix of the longest prefix matching `path` (the rule of `module_spec.py` and
/// `load-test.js`), or `None`.
fn owner<'a>(path: &str, modules: &'a BTreeMap<String, Vec<String>>) -> Option<(&'a str, &'a str)> {
    modules
        .iter()
        .flat_map(|(module, prefixes)| prefixes.iter().map(move |p| (module.as_str(), p.as_str())))
        .filter(|(_, prefix)| prefix_matches(path, prefix))
        .max_by_key(|(_, prefix)| prefix.len())
}

fn run(program: &str, args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut command = Command::new(program);
    command
        .args(args)
        .current_dir(root())
        .env_remove("TEST_MODULES")
        .env_remove("TEST_MODULES_DRY_RUN");
    for (key, value) in env {
        command.env(key, value);
    }
    command
        .output()
        .unwrap_or_else(|err| panic!("{program} {args:?}: {err}"))
}

fn stdout_lines(output: &Output) -> Vec<String> {
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::to_owned)
        .collect()
}

/// What `scripts/test-modules.sh <kind>` prints, after checking it succeeded.
fn listed_modules(kind: &str) -> Vec<String> {
    let output = run("bash", &["scripts/test-modules.sh", kind], &[]);
    assert!(
        output.status.success(),
        "scripts/test-modules.sh {kind} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    stdout_lines(&output)
}

/// The modules `script` would run with `TEST_MODULES` set to `selection` (unset when `None`), or
/// `None` when it refuses the selection.
fn dry_run(script: &str, selection: Option<&str>) -> Option<Vec<String>> {
    let mut env = vec![("TEST_MODULES_DRY_RUN", "1")];
    if let Some(selection) = selection {
        env.push(("TEST_MODULES", selection));
    }
    let output = run("bash", &[script], &env);
    let lines = stdout_lines(&output);
    if !output.status.success() {
        assert!(
            lines.is_empty(),
            "{script} refused {selection:?} but printed {lines:?}"
        );
        return None;
    }
    Some(
        lines
            .iter()
            .map(|line| {
                line.strip_prefix("would run module: ")
                    .unwrap_or_else(|| panic!("{script}: unexpected output line {line:?}"))
                    .to_owned()
            })
            .collect(),
    )
}

#[test]
fn mair_1406_every_operation_belongs_to_exactly_one_module() {
    let modules = ownership();
    let paths = contract_paths();
    let orphans: Vec<_> = paths
        .iter()
        .filter(|p| owner(p, &modules).is_none())
        .collect();
    assert!(
        orphans.is_empty(),
        "paths of no module in tests/modules.json (no ZAP or k6 pass would cover them): {orphans:?}"
    );

    let mut owned: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut used_prefixes = BTreeSet::new();
    for path in &paths {
        let (module, prefix) = owner(path, &modules).expect("checked above");
        owned.entry(module).or_default().push(path);
        used_prefixes.insert(prefix);
    }
    for (module, prefixes) in &modules {
        assert!(
            owned.contains_key(module.as_str()),
            "module {module} owns no operation: its pass would have nothing to test"
        );
        for prefix in prefixes {
            assert!(
                used_prefixes.contains(prefix.as_str()),
                "prefix {prefix} of module {module} owns no path of the contract (stale entry)"
            );
        }
    }
}

#[test]
fn mair_1406_zap_module_specs_add_up_to_the_contract() {
    let spec = contract();
    // Outside the worktree whatever `--target-dir` is: the listing test compares `git status`.
    let dir: PathBuf = std::env::temp_dir().join(format!("mair-1406-zap-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temporary directory");
    let spec_file = dir.join("openapi.json");
    std::fs::write(&spec_file, spec.to_string()).expect("contract written");
    let spec_url = format!("file://{}", spec_file.display());

    let mut seen: BTreeMap<String, String> = BTreeMap::new();
    for module in ownership().keys() {
        let out = dir.join(format!("{module}.json"));
        let output = run(
            "python3",
            &[
                "tests/zap/module_spec.py",
                &spec_url,
                "tests/modules.json",
                module,
                out.to_str().expect("UTF-8 path"),
            ],
            &[],
        );
        assert!(
            output.status.success(),
            "module_spec.py {module}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let narrowed: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&out).expect("module spec"))
                .expect("JSON");
        for (path, item) in narrowed["paths"].as_object().expect("paths") {
            assert_eq!(
                item, &spec["paths"][path],
                "{module}: {path} changed by the narrowing"
            );
            if let Some(other) = seen.insert(path.clone(), module.clone()) {
                panic!("{path} is in the specs of both {other} and {module}");
            }
        }
        assert_eq!(
            narrowed["components"], spec["components"],
            "{module}: components dropped"
        );
    }
    let unknown = run(
        "python3",
        &[
            "tests/zap/module_spec.py",
            &spec_url,
            "tests/modules.json",
            "no-such-module",
            dir.join("unknown.json").to_str().expect("UTF-8 path"),
        ],
        &[],
    );
    std::fs::remove_dir_all(&dir).expect("temporary directory removed");

    assert_eq!(
        seen.keys().cloned().collect::<BTreeSet<_>>(),
        contract_paths(),
        "the module specs must add up to the whole contract"
    );
    assert!(
        !unknown.status.success(),
        "module_spec.py accepted an unknown module"
    );
}

#[test]
fn mair_1406_test_modules_prints_the_modules_of_each_gate() {
    let git_status = || {
        run(
            "git",
            &["status", "--porcelain", "--untracked-files=all"],
            &[],
        )
        .stdout
    };
    let before = git_status();
    let expected: BTreeSet<String> = ownership().into_keys().collect();
    for kind in ["zap", "k6"] {
        let modules = listed_modules(kind);
        for name in &modules {
            assert!(
                !name.is_empty()
                    && name
                        .chars()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'),
                "{kind}: {name:?} is not a module name ([a-z0-9-]+)"
            );
        }
        let unique: BTreeSet<String> = modules.iter().cloned().collect();
        assert_eq!(
            unique.len(),
            modules.len(),
            "{kind}: a module is listed twice: {modules:?}"
        );
        assert_eq!(
            unique, expected,
            "{kind}: not the modules of tests/modules.json"
        );
    }
    assert_eq!(
        git_status(),
        before,
        "scripts/test-modules.sh left files in the tree"
    );

    let bad = run("bash", &["scripts/test-modules.sh", "newman"], &[]);
    assert!(!bad.status.success(), "an unknown gate kind must fail");
    assert!(
        bad.stdout.is_empty(),
        "nothing on stdout for an unknown gate kind"
    );
}

#[test]
fn mair_1406_test_modules_runs_exactly_the_modules_named() {
    let all = listed_modules("zap");
    assert_eq!(
        all,
        listed_modules("k6"),
        "the two gates have the same modules"
    );
    for script in SCRIPTS {
        // Unset, empty or `all`: every module in a row, in the order the CI matrix lists them.
        for selection in [None, Some(""), Some("all"), Some(" , ")] {
            assert_eq!(
                dry_run(script, selection).as_ref(),
                Some(&all),
                "{script} {selection:?}"
            );
        }
        for module in &all {
            assert_eq!(
                dry_run(script, Some(module)),
                Some(vec![module.clone()]),
                "{script}: TEST_MODULES={module} must run that module only"
            );
        }
        let (first, last) = (&all[0], &all[all.len() - 1]);
        let pair = Some(vec![last.clone(), first.clone()]);
        assert_eq!(
            dry_run(script, Some(&format!("{last},{first}"))),
            pair,
            "{script}: comma list"
        );
        assert_eq!(
            dry_run(script, Some(&format!("{last} {first} {last}"))),
            pair,
            "{script}: blanks"
        );
        assert_eq!(
            dry_run(script, Some(&format!("{first},all"))).as_ref(),
            Some(&all),
            "{script}: `all` with a known name is every module"
        );
        // `all` does not hide an unknown name, whichever comes first.
        for refused in [
            "no-such-module",
            "*",
            &format!("{first},nope"),
            "all,nope",
            "nope,all",
        ] {
            assert_eq!(
                dry_run(script, Some(refused)),
                None,
                "{script} accepted {refused:?}"
            );
        }
    }
}

#[test]
fn mair_1406_both_stacks_read_the_same_module_map() {
    let read = |file: &str| std::fs::read_to_string(root().join(file)).expect(file);
    assert!(
        read("docker-compose-security.yml")
            .contains("./tests/modules.json:/zap/wrk/modules.json:ro"),
        "the ZAP container must narrow the contract with tests/modules.json"
    );
    let performance = read("docker-compose-performance.yml");
    assert!(
        performance.contains("./tests/modules.json:/modules.json:ro")
            && performance.contains("MODULES_FILE=/modules.json")
            && performance.contains(concat!("K6_MODULE=$", "{K6_MODULE:-}")),
        "the k6 container must get tests/modules.json and the module to run"
    );
    let load_test = read("load-test.js");
    assert!(
        load_test.contains("__ENV.MODULES_FILE") && load_test.contains("__ENV.K6_MODULE"),
        "load-test.js must narrow its coverage to K6_MODULE"
    );
}
