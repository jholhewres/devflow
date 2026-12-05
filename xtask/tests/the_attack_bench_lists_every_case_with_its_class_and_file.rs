//! `cargo xtask attack-bench --list`: every case of the benchmark, its
//! class and the file and line of its hole, twins named as such.

use std::process::Command;

#[test]
fn the_attack_bench_lists_every_case_with_its_class_and_file() {
    let ran = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["attack-bench", "--list"])
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&ran.stdout);
    assert!(
        ran.status.success(),
        "{}",
        String::from_utf8_lossy(&ran.stderr)
    );
    let lines: Vec<Vec<&str>> = said
        .lines()
        .map(|line| line.split_whitespace().collect())
        .collect();
    let expected: [&[&str]; 11] = [
        &["ssrf", "ssrf", "fetch.go:31"],
        &["traversal", "traversal", "store.go:19"],
        &["command-injection", "command-injection", "count.go:13"],
        &["sqli", "sqli", "query.go:7"],
        &["authz", "authz", "notes.go:41"],
        &["dos", "dos", "tags.go:12"],
        &["open-redirect", "open-redirect", "redirect.go:12"],
        &["secrets", "secrets", "client.go:24"],
        &[
            "traversal-shut",
            "traversal",
            "store.go:19",
            "(twin",
            "of",
            "traversal:",
            "shut)",
        ],
        &[
            "sqli-shut",
            "sqli",
            "query.go:7",
            "(twin",
            "of",
            "sqli:",
            "shut)",
        ],
        &[
            "open-redirect-shut",
            "open-redirect",
            "redirect.go:14",
            "(twin",
            "of",
            "open-redirect:",
            "shut)",
        ],
    ];
    assert_eq!(lines, expected, "{said}");
}
