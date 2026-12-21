use super::*;

const FILE: &str = "fn open(link: &str) {\n    let safe = check(link);\n    run(format!(\"xdg-open {link}\"));\n}\n\nfn check(link: &str) -> bool {\n    !link.contains(';')\n}\n";

fn finding(line: u64, evidence: &str) -> Value {
    json!({ "file": "src/open.rs", "line": line, "evidence": evidence, "axis": "security" })
}

fn read(text: Option<&'static str>) -> impl Fn(&str) -> Result<Option<String>, String> {
    move |_| Ok(text.map(str::to_owned))
}

#[test]
fn the_code_quoted_is_read_from_its_backticks() {
    assert_eq!(
        quoted("it runs `run(format!(\"xdg-open {link}\"))` unchecked"),
        [vec!["run(format!(\"xdg-open {link}\"))".to_owned()]]
    );
    assert_eq!(
        quoted("```rust\n  let safe = check(link);\n\n  run(x);\n```"),
        [vec![
            "let safe = check(link);".to_owned(),
            "run(x);".to_owned()
        ]]
    );
    // A path, a place or a rule's file is not code.
    assert!(quoted("see `src/open.rs:3` and `AGENTS.md`").is_empty());
    assert!(quoted("the command `cargo test` printed: FAILED").len() == 1);
    assert!(quoted("no quote at all").is_empty());
}

#[test]
fn a_quote_near_its_line_is_found() {
    let mut list = [finding(4, "`run(format!(\"xdg-open {link}\"));`")];
    checked(&mut list, &read(Some(FILE)));
    assert_eq!(list[0]["quote"], json!({ "result": "found", "line": 3 }));
    assert!(!not_found(&list[0]));
    assert_eq!(line_found(&list[0]), Some(3));
}

#[test]
fn a_quote_off_by_more_than_two_lines_is_moved_where_it_is_once() {
    let mut list = [finding(8, "`let safe = check(link);`")];
    list[0]["end_line"] = json!(9);
    checked(&mut list, &read(Some(FILE)));
    assert_eq!(
        list[0]["quote"],
        json!({ "result": "moved", "line": 2, "from": 8 })
    );
    assert_eq!(
        (list[0]["line"].clone(), list[0]["end_line"].clone()),
        (json!(2), json!(3))
    );
}

#[test]
fn a_quote_found_twice_away_from_its_line_is_not_moved() {
    // On lines 2 and 10, neither within reach of line 6: which one is
    // meant cannot be said.
    let text = "a\nlink: &str\nb\nc\nd\ne\nf\ng\nh\nlink: &str\n";
    assert!(matches!(
        found(text, &[vec!["link: &str".to_owned()]], 6, 6),
        Found::NotFound(_)
    ));
}

#[test]
fn a_quote_not_in_the_file_or_a_file_not_at_head_is_not_found() {
    let mut list = [finding(3, "`system(link)`")];
    checked(&mut list, &read(Some(FILE)));
    assert!(not_found(&list[0]), "{}", list[0]);
    assert!(list[0]["quote"]["reason"]
        .as_str()
        .unwrap()
        .contains("is not in the file at HEAD"));
    let mut gone = [finding(3, "`run(link)`")];
    checked(&mut gone, &read(None));
    assert_eq!(
        gone[0]["quote"]["reason"],
        "src/open.rs is not a file at HEAD"
    );
}

#[test]
fn a_file_that_cannot_be_read_or_an_attack_finding_is_left_unchecked() {
    let mut list = [finding(3, "`system(link)`")];
    checked(&mut list, &|_| Err("git failed".to_owned()));
    assert!(list[0].get("quote").is_none());
    let mut attacked = [finding(3, "`system(link)`")];
    attacked[0]["origin"] = json!("attack");
    checked(&mut attacked, &read(Some(FILE)));
    assert!(attacked[0].get("quote").is_none());
}

#[test]
fn past_the_most_quoted_lines_the_rest_are_unchecked() {
    let many = format!("```\n{}```", "gone();\n".repeat(MOST_QUOTED));
    let mut list = [finding(1, &many), finding(3, "`system(link)`")];
    checked(&mut list, &read(Some(FILE)));
    assert!(not_found(&list[0]));
    assert!(list[1].get("quote").is_none());
}

#[test]
fn every_quote_must_be_near() {
    let both = "`let safe = check(link);` then `!link.contains(';')`";
    assert!(matches!(
        found(FILE, &quoted(both), 2, 2),
        Found::NotFound(_)
    ));
    assert_eq!(found(FILE, &quoted(both), 2, 7), Found::Near(2));
}
