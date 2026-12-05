//! devflow never computes, sums, caps or reports a cost in dollars: it
//! measures by time, tokens and outcome. AGENTS.md says so, and no page a
//! person or an agent reads says a dollar figure.

use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("the workspace")
        .to_path_buf()
}

fn read(page: &Path) -> String {
    std::fs::read_to_string(page).unwrap_or_else(|why| panic!("{}: {why}", page.display()))
}

/// Every markdown page under `folder`, however deep.
fn pages_in(folder: &Path, pages: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(folder).expect("a folder") {
        let path = entry.expect("an entry").path();
        if path.is_dir() {
            pages_in(&path, pages);
        } else if path.extension().is_some_and(|kind| kind == "md") {
            pages.push(path);
        }
    }
}

/// Whether `line` says an amount of dollars: `US$`, or `$` before a
/// number with cents.
fn dollars(line: &str) -> bool {
    line.contains("US$")
        || line.match_indices('$').any(|(at, _)| {
            let rest = &line[at + 1..];
            let whole = rest.chars().take_while(char::is_ascii_digit).count();
            whole > 0
                && rest[whole..].starts_with('.')
                && rest[whole + 1..].starts_with(|ch: char| ch.is_ascii_digit())
        })
}

#[test]
fn agents_md_says_devflow_never_computes_sums_caps_or_reports_a_dollar_cost() {
    let rules = read(&root().join("AGENTS.md"));
    assert!(
        rules.contains("never computes, sums, caps or reports a cost in dollars"),
        "{rules}"
    );
    assert!(rules.contains("time, tokens and outcome"), "{rules}");
}

#[test]
fn the_docs_and_skills_say_no_dollar_figure() {
    let root = root();
    let mut pages: Vec<PathBuf> = ["README.md", "README.pt-BR.md", "AGENTS.md", "SECURITY.md"]
        .iter()
        .map(|page| root.join(page))
        .collect();
    for folder in [
        "docs",
        "flow",
        "bench",
        "crates/engine/tests/fixtures/devpit",
    ] {
        pages_in(&root.join(folder), &mut pages);
    }
    assert!(pages.len() > 20, "{pages:?}");
    let said: Vec<String> = pages
        .iter()
        .flat_map(|page| {
            read(page)
                .lines()
                .enumerate()
                .filter(|(_, line)| dollars(line))
                .map(|(at, line)| format!("{}:{}: {line}", page.display(), at + 1))
                .collect::<Vec<_>>()
        })
        .collect();
    assert!(said.is_empty(), "{}", said.join("\n"));
    assert!(dollars("cost: US$ 3.00") && dollars("spent $0.42"));
    assert!(!dollars("\"$1\" and ${HOME}.") && !dollars("$DEVFLOW_EXPLOIT"));
}
