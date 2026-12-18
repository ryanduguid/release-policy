// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Workflow contracts for `docs-policy.yml` and `docs/attribution-policy-stage2.yml`.
//!
//! Replaces `tests/test_docs_policy_workflow.py`.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use regex::Regex;

const CHECKOUT_SHA: &str = "3d3c42e5aac5ba805825da76410c181273ba90b1";

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn read(relative: &str) -> String {
    fs::read_to_string(root().join(relative))
        .expect(relative)
        .replace("\r\n", "\n")
}

fn uncomment_yaml_line(line: &str) -> String {
    let mut single = false;
    let mut double = false;
    let mut escaped = false;
    let chars: Vec<char> = line.chars().collect();
    for (idx, &ch) in chars.iter().enumerate() {
        if double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                double = false;
            }
        } else if single {
            if ch == '\'' {
                single = false;
            }
        } else if ch == '"' {
            double = true;
        } else if ch == '\'' {
            single = true;
        } else if ch == '#' && (idx == 0 || chars[idx - 1].is_whitespace()) {
            return chars[..idx]
                .iter()
                .collect::<String>()
                .trim_end()
                .to_owned();
        }
    }
    line.trim_end().to_owned()
}

fn simple_scalar(raw: &str) -> String {
    let trimmed = raw.trim();
    assert!(!trimmed.is_empty(), "empty scalar");
    assert!(
        !matches!(
            trimmed.as_bytes()[0],
            b'&' | b'*' | b'{' | b'[' | b'|' | b'>'
        ),
        "unsupported YAML scalar: {trimmed:?}"
    );
    if let Some(inner) = trimmed.strip_prefix('\'') {
        let val = inner.strip_suffix('\'').expect("terminated single quote");
        assert!(!val.contains('\''), "unescaped single quote in {trimmed:?}");
        return val.to_owned();
    }
    if let Some(inner) = trimmed.strip_prefix('"') {
        let val = inner.strip_suffix('"').expect("terminated double quote");
        assert!(
            !val.contains('\\') && !val.contains('"'),
            "unsupported double-quote escape in {trimmed:?}"
        );
        return val.to_owned();
    }
    assert!(
        !trimmed.contains('\'') && !trimmed.contains('"'),
        "stray quote in unquoted scalar: {trimmed:?}"
    );
    trimmed.to_owned()
}

fn mapping_entries(block: &str, indent: usize) -> Vec<(String, String, usize)> {
    let key_re =
        Regex::new(r#"^([A-Za-z0-9_-]+|'[A-Za-z0-9_-]+'|"[A-Za-z0-9_-]+"):(?:[ \t]+(.*))?$"#)
            .expect("valid mapping key regex");
    let mut entries = Vec::new();
    for (idx, raw) in block.lines().enumerate() {
        let line = uncomment_yaml_line(raw);
        if line.trim().is_empty() {
            continue;
        }
        let spaces = line.len() - line.trim_start_matches(' ').len();
        if spaces > indent {
            continue;
        }
        assert_eq!(spaces, indent, "unexpected indent on line {raw:?}");
        let cap = key_re
            .captures(&line[indent..])
            .unwrap_or_else(|| panic!("unsupported YAML mapping line: {raw:?}"));
        let key = simple_scalar(&cap[1]);
        let rest = cap.get(2).map_or("", |m| m.as_str()).trim().to_owned();
        entries.push((key, rest, idx));
    }
    entries
}

fn mapping_keys(block: &str, indent: usize) -> Vec<String> {
    mapping_entries(block, indent)
        .into_iter()
        .map(|(k, _, _)| k)
        .collect()
}

fn mapping_block(block: &str, key: &str, indent: usize) -> String {
    let matches: Vec<(String, usize)> = mapping_entries(block, indent)
        .into_iter()
        .filter(|(k, _, _)| k == key)
        .map(|(_, rest, idx)| (rest, idx))
        .collect();
    assert_eq!(
        matches.len(),
        1,
        "expected unique block {key} at indent {indent}"
    );
    let (ref rest, start) = matches[0];
    assert!(
        rest.is_empty(),
        "non-empty block header for {key}: {rest:?}"
    );
    let lines: Vec<&str> = block.lines().collect();
    let mut out = Vec::new();
    for &raw in &lines[start + 1..] {
        let clean = uncomment_yaml_line(raw);
        if clean.trim().is_empty() {
            out.push(raw);
            continue;
        }
        let spaces = raw.len() - raw.trim_start_matches(' ').len();
        if spaces <= indent {
            break;
        }
        out.push(raw);
    }
    out.join("\n")
}

fn mapping_value(block: &str, key: &str, indent: usize) -> String {
    let matches: Vec<String> = mapping_entries(block, indent)
        .into_iter()
        .filter(|(k, _, _)| k == key)
        .map(|(_, rest, _)| rest)
        .collect();
    assert_eq!(
        matches.len(),
        1,
        "expected unique key {key} at indent {indent}"
    );
    simple_scalar(&matches[0])
}

fn permission_map(block: &str, indent: usize) -> BTreeMap<String, String> {
    let perms = mapping_block(block, "permissions", indent);
    let mut map = BTreeMap::new();
    for (k, rest, _) in mapping_entries(&perms, indent + 2) {
        let prev = map.insert(k.clone(), simple_scalar(&rest));
        assert!(prev.is_none(), "duplicate permission key {k:?}");
    }
    map
}

#[test]
fn closed_interface_permissions_and_pin_checks() {
    let workflow = read(".github/workflows/docs-policy.yml");
    assert_eq!(
        mapping_keys(&workflow, 0),
        vec!["name", "on", "permissions", "jobs"]
    );
    let trigger = mapping_block(&workflow, "on", 0);
    assert_eq!(mapping_keys(&trigger, 2), vec!["workflow_call"]);
    let call = mapping_block(&trigger, "workflow_call", 2);
    assert_eq!(mapping_keys(&call, 4), vec!["inputs"]);
    let inputs = mapping_block(&call, "inputs", 4);
    assert_eq!(
        mapping_keys(&inputs, 6),
        vec!["config", "changed-from", "json-output"]
    );
    assert_eq!(
        permission_map(&workflow, 0),
        BTreeMap::from([("contents".to_owned(), "read".to_owned())])
    );

    let jobs = mapping_block(&workflow, "jobs", 0);
    assert_eq!(mapping_keys(&jobs, 2), vec!["docs-policy"]);
    let job = mapping_block(&jobs, "docs-policy", 2);
    assert_eq!(
        permission_map(&job, 4),
        BTreeMap::from([("contents".to_owned(), "read".to_owned())])
    );
    assert_eq!(mapping_value(&job, "runs-on", 4), "ubuntu-24.04");
    assert_eq!(mapping_value(&job, "timeout-minutes", 4), "10");
    assert_eq!(
        job.matches(&format!("uses: actions/checkout@{CHECKOUT_SHA}"))
            .count(),
        2
    );
    assert!(job.contains(r#"[[ "$MODULE_SHA" =~ ^[0-9a-f]{40}$ ]]"#));
    assert!(job.contains(r#"test "$(git -C policy rev-parse HEAD)" = "$MODULE_SHA""#));
    assert!(job.contains(concat!(
        r#"test "$MODULE_REF" = "#,
        r#""ryanduguid/release-policy/.github/workflows/docs-policy.yml@$MODULE_SHA""#,
    )));
}

#[test]
fn runs_pinned_binary_without_python_or_cargo() {
    let workflow = read(".github/workflows/docs-policy.yml");
    for forbidden in [
        "actions/setup-python",
        "check_docs_policy.py",
        "cargo",
        "python",
    ] {
        assert!(!workflow.contains(forbidden), "unexpected {forbidden}");
    }
    let step = workflow
        .rsplit_once("        run: |\n")
        .expect("run step")
        .1;
    let order = [
        "unset RELEASE_POLICY_BIN",
        r#". "$GITHUB_WORKSPACE/policy/scripts/gates.sh""#,
        r#"rp="$(release_policy_bin)""#,
        r#"printf '::stop-commands::%s\n' "$marker""#,
        r#"trap 'printf "\n::%s::\n" "$marker"' EXIT"#,
        r#""$rp" check-docs-policy "${args[@]}""#,
    ];
    let positions: Vec<usize> = order
        .iter()
        .map(|marker| {
            step.find(marker)
                .unwrap_or_else(|| panic!("missing {marker}"))
        })
        .collect();
    let mut sorted = positions.clone();
    sorted.sort();
    assert_eq!(positions, sorted);
}

#[cfg(target_os = "linux")]
fn dedent(block: &str) -> String {
    let min_indent = block
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| line.len() - line.trim_start_matches(' ').len())
        .min()
        .unwrap_or(0);
    block
        .lines()
        .map(|line| {
            if line.len() >= min_indent {
                &line[min_indent..]
            } else {
                line.trim_start_matches(' ')
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(target_os = "linux")]
fn write_exec_script(path: &Path, body: &str) {
    use std::os::unix::fs::PermissionsExt;
    fs::write(path, body).expect("write fixture script");
    let mut perms = fs::metadata(path).expect("script metadata").permissions();
    perms.set_mode(0o755);
    fs::set_permissions(path, perms).expect("chmod script");
}

#[cfg(target_os = "linux")]
#[test]
fn workflow_step_unsets_override_wraps_output_and_forwards_flags() {
    use std::process::Command;
    let workflow = read(".github/workflows/docs-policy.yml");
    let step = dedent(
        workflow
            .rsplit_once("        run: |\n")
            .expect("run step")
            .1,
    );
    let temp = tempfile::TempDir::new().expect("tempdir");
    let consumer = temp.path().join("consumer");
    let scripts = temp.path().join("policy/scripts");
    fs::create_dir_all(&consumer).expect("consumer dir");
    fs::create_dir_all(&scripts).expect("scripts dir");
    let fake_bin = temp.path().join("fake-rp");
    write_exec_script(
        &fake_bin,
        concat!(
            "#!/usr/bin/env bash\nset -euo pipefail\n",
            "printf \"args:%s\\n\" \"$*\"\n",
            "printf \"::notice::consumer-controlled\\n\"\n",
            "exit \"${FAKE_EXIT:-0}\"\n",
        ),
    );
    fs::write(
        scripts.join("gates.sh"),
        concat!(
            "release_policy_bin() {\n",
            "  if [ -n \"${RELEASE_POLICY_BIN:-}\" ]; then\n",
            "    echo \"override leaked\" >&2; return 99\n",
            "  fi\n",
            "  printf \"%s\\n\" \"$TEST_RP_BIN\"\n",
            "}\n",
        ),
    )
    .expect("write gates.sh");
    let stop_re = Regex::new(r"^::stop-commands::[a-f0-9-]{36}$").expect("uuid stop regex");
    let cases = [
        (
            0,
            "docs-standard.json",
            "",
            "false",
            "check-docs-policy --repo . --config docs-standard.json",
        ),
        (
            1,
            "custom.json",
            "origin/main",
            "true",
            concat!(
                "check-docs-policy --repo . --config custom.json ",
                "--changed-from origin/main --json",
            ),
        ),
        (
            2,
            "missing.json",
            "",
            "false",
            "check-docs-policy --repo . --config missing.json",
        ),
    ];
    for (code, config, changed_from, as_json, expected_args) in cases {
        let out = Command::new("bash")
            .args(["-c", &step])
            .current_dir(&consumer)
            .env("GITHUB_WORKSPACE", temp.path())
            .env("RELEASE_POLICY_BIN", "/nonexistent/poison")
            .env("TEST_RP_BIN", &fake_bin)
            .env("FAKE_EXIT", code.to_string())
            .env("DOCS_CONFIG", config)
            .env("DOCS_CHANGED_FROM", changed_from)
            .env("DOCS_JSON", as_json)
            .output()
            .expect("run workflow step");
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(out.status.code(), Some(code), "{combined}");
        let lines: Vec<&str> = combined.lines().collect();
        assert!(stop_re.is_match(lines[0]), "first line: {:?}", lines[0]);
        let marker = lines[0].rsplit("::").next().expect("marker");
        assert_eq!(lines[lines.len() - 1], format!("::{marker}::"));
        let body = lines[1..lines.len() - 1].join("\n");
        assert!(body.contains(&format!("args:{expected_args}")), "{body}");
        assert!(body.contains("::notice::consumer-controlled"), "{body}");
    }
}

#[test]
fn stage2_attribution_draft_uses_gates_sh_and_rust_binary() {
    let stage2 = read("docs/attribution-policy-stage2.yml");
    for forbidden in ["attribution_status.py", "cargo", "python"] {
        assert!(!stage2.contains(forbidden), "unexpected {forbidden}");
    }
    assert!(stage2.contains(r#"cp policy/scripts/gates.sh "$RUNNER_TEMP/gates.sh""#));
    assert_eq!(stage2.matches("unset RELEASE_POLICY_BIN").count(), 2);
    assert_eq!(stage2.matches(r#". "$RUNNER_TEMP/gates.sh""#).count(), 2);
    assert_eq!(stage2.matches(r#"rp="$(release_policy_bin)""#).count(), 2);
    assert!(
        Regex::new(r#""\$rp" attribution-status prepare \\"#)
            .expect("valid prepare regex")
            .is_match(&stage2)
    );
    assert!(
        Regex::new(r#""\$rp" attribution-status finish \\"#)
            .expect("valid finish regex")
            .is_match(&stage2)
    );
    assert!(!root().join("scripts/check_docs_policy.py").exists());
    assert!(!root().join("scripts/attribution_status.py").exists());
}
