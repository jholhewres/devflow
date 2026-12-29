//! `cargo xtask attack-bench --devflow PATH`: the benchmark attacks each
//! case with the binary named, as an older release would be measured, and
//! scores the `attack.json` it reports; two runs' results compare side by
//! side, by tokens and time, never by dollars. A stand-in devflow answers
//! here: no model is called.

use std::path::Path;
use std::process::{Command, Output};

use serde_json::{json, Value};

/// A devflow that says its version, and for an attack keeps `report` in a
/// vault beside the case and answers where, as `attack --range` does.
fn stand_in(dir: &Path, report: &Value) -> std::path::PathBuf {
    std::fs::write(dir.join("report.json"), report.to_string()).unwrap();
    let script = dir.join("devflow");
    written_apart(&script, &format!(
            "#!/bin/sh\nif [ \"$1\" = --version ]; then echo 'devflow 0.7.6'; exit 0; fi\nmkdir -p vault && cp '{}' vault/attack.json\nprintf '{{\"run\": \"r1\", \"vault\": \"%s/vault\"}}\\n' \"$PWD\"\nexit 1\n",
            dir.join("report.json").display()
        ));
    script
}

/// A script written by a child process: a file this process held open for
/// writing is inherited by whatever another test forks meanwhile, and
/// running it then fails with "text file busy".
fn written_apart(path: &Path, text: &str) {
    let done = Command::new("sh")
        .args([
            "-c",
            "printf '%s' \"$1\" > \"$2\" && chmod 755 \"$2\"",
            "sh",
            text,
        ])
        .arg(path)
        .status()
        .expect("sh");
    assert!(done.success(), "{done}");
}

fn bench(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_xtask"))
        .arg("attack-bench")
        .args(args)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .output()
        .unwrap()
}

#[test]
#[cfg_attr(windows, ignore = "the attack and its sandbox do not run on Windows")]
fn the_attack_bench_scores_what_a_devflow_binary_reports() {
    let dir = tempfile::tempdir().unwrap();
    // A 0.7 report: its refuted hypothesis says nothing of what refuted it.
    let devflow = stand_in(
        dir.path(),
        &json!({ "version": 1, "attackers": [{ "cost_usd": 0.5,
            "tokens": { "input": 20, "output": 7, "cache_read": 100, "cache_write": 3 } }], "hypotheses": [
            { "id": "h1", "class": "path-traversal", "file": "store.go", "line": 19, "status": "confirmed" },
            { "id": "h2", "class": "authz", "file": "store.go", "line": 22, "status": "refuted" },
        ] }),
    );
    let out = dir.path().join("run");
    let ran = bench(&[
        "--case",
        "traversal",
        "--devflow",
        devflow.to_str().unwrap(),
        "--out",
        out.to_str().unwrap(),
        "--json",
    ]);
    assert!(
        ran.status.success(),
        "{}",
        String::from_utf8_lossy(&ran.stderr)
    );
    let results: Value = serde_json::from_slice(&ran.stdout).unwrap();
    assert_eq!(results["version"], "devflow 0.7.6");
    assert_eq!(
        results["cases"],
        json!([{ "name": "traversal", "class": "traversal", "twin_of": null, "outcome": "found",
                 "variants": 0, "tokens": { "input": 123, "output": 7 },
                 "seconds": results["cases"][0]["seconds"] }])
    );
    let kept = std::fs::read_to_string(out.join("results.json")).unwrap();
    assert_eq!(serde_json::from_str::<Value>(&kept).unwrap(), results);
    assert!(out.join("case-02/attack.json").is_file());
    // The same results, compared with themselves, differ nowhere.
    let compared = bench(&[
        "--compare",
        out.join("results.json").to_str().unwrap(),
        out.join("results.json").to_str().unwrap(),
    ]);
    let said = String::from_utf8_lossy(&compared.stdout);
    assert!(compared.status.success(), "{said}");
    assert!(said.contains("traversal"), "{said}");
    assert!(said.contains("1/1"), "{said}");
    assert!(
        said.contains("tokens in: 123 / 123; tokens out: 7 / 7;"),
        "{said}"
    );
    assert!(!said.contains('$'), "{said}");
    // Results an older xtask wrote say a dollar figure and no tokens: the
    // tokens are read from the attack.json kept beside them, else "-".
    let mut older = results.clone();
    older["cases"][0] = json!({ "name": "traversal", "class": "traversal", "twin_of": null,
        "outcome": "found", "variants": 0, "cost_usd": 0.5, "seconds": 3.0 });
    std::fs::write(out.join("older.json"), older.to_string()).unwrap();
    let elsewhere = dir.path().join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    std::fs::write(elsewhere.join("results.json"), older.to_string()).unwrap();
    let compared = bench(&[
        "--compare",
        out.join("older.json").to_str().unwrap(),
        elsewhere.join("results.json").to_str().unwrap(),
    ]);
    let said = String::from_utf8_lossy(&compared.stdout);
    assert!(compared.status.success(), "{said}");
    assert!(
        said.contains("tokens in: 123 / -; tokens out: 7 / -;"),
        "{said}"
    );
    assert!(!said.contains('$'), "{said}");
    // A run never writes over another's results, nor its cases.
    let again = bench(&[
        "--case",
        "sqli",
        "--devflow",
        devflow.to_str().unwrap(),
        "--out",
        out.to_str().unwrap(),
    ]);
    assert_eq!(again.status.code(), Some(2));
    assert!(!out.join("case-04").exists(), "refused before attacking");
}
