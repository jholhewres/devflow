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
    // meant cannot be said, so the finding stays, its quote found.
    let text = "a\nlink: &str\nb\nc\nd\ne\nf\ng\nh\nlink: &str\n";
    assert_eq!(
        found(text, &[vec!["link: &str".to_owned()]], 6, 6),
        Found::Away(2)
    );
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
fn one_quote_near_is_enough_and_context_away_is_never_held_against_it() {
    let both = "`let safe = check(link);` then `!link.contains(';')`";
    assert_eq!(found(FILE, &quoted(both), 2, 2), Found::Near(2));
    assert_eq!(found(FILE, &quoted(both), 7, 7), Found::Near(7));
    // One quote invented, one real: the real one stands for it.
    let mixed = "`system(link)` and `!link.contains(';')`";
    assert_eq!(found(FILE, &quoted(mixed), 7, 7), Found::Near(7));
}

#[test]
fn a_place_before_a_quote_names_the_file_it_is_looked_for_in() {
    let evidence = "sbmh.js:48 `if (needleLength > 256) {` · sbmh.js:55-56 `this._occ = new Uint8Array(256)` / `.fill(needleLength)` · Dicer.js:106 `new StreamSearch(boundary)`";
    let quotes = quoted_at(evidence);
    let at: Vec<Option<&str>> = quotes.iter().map(|quote| quote.at.as_deref()).collect();
    assert_eq!(
        at,
        [
            Some("sbmh.js"),
            Some("sbmh.js"),
            Some("sbmh.js"),
            Some("Dicer.js")
        ]
    );
    // A span that is the place names the next one's file; words that are
    // not a place name none.
    let spanned = quoted_at("`src/a.rs:3` `run(x)` and then `ok()`");
    assert_eq!(spanned[0].at.as_deref(), Some("src/a.rs"));
    assert_eq!(spanned[1].at, None);
    assert!(names_file("sbmh.js", "deps/streamsearch/sbmh.js"));
    assert!(names_file("./src/a.rs", "src/a.rs"));
    assert!(!names_file("a.rs", "src/ba.rs"));
}

#[test]
fn a_quote_of_another_file_is_looked_for_there() {
    let test = "t.assert.throws(() => open(''))\n";
    let reader = |path: &str| -> Result<Option<String>, String> {
        Ok(match path {
            "src/open.rs" => Some(FILE.to_owned()),
            "tests/open.rs" => Some(test.to_owned()),
            _ => None,
        })
    };
    // Only another file quoted, and it is there: elsewhere, holding.
    let mut list = [finding(
        3,
        "tests/open.rs:1 `t.assert.throws(() => open(''))`",
    )];
    checked(&mut list, &reader);
    assert_eq!(
        list[0]["quote"],
        json!({ "result": "elsewhere", "file": "tests/open.rs", "line": 1 })
    );
    assert!(!not_found(&list[0]));
    assert_eq!(
        line_found(&list[0]),
        None,
        "a line of another file is not this one's"
    );
    // Its own quote near, the other file's not there: it stands.
    let mut list = [finding(
        3,
        "`run(format!(\"xdg-open {link}\"));` and tests/open.rs:9 `assert!(false)`",
    )];
    checked(&mut list, &reader);
    assert_eq!(list[0]["quote"]["result"], "found");
    // Nothing it quotes is anywhere: invented.
    let mut list = [finding(
        3,
        "`system(link)` and tests/open.rs:9 `assert!(false)`",
    )];
    checked(&mut list, &reader);
    assert!(not_found(&list[0]), "{}", list[0]);
    // A file that cannot be found is not counted either way.
    let mut list = [finding(3, "Gone.js:3 `whatever()`")];
    checked(&mut list, &reader);
    assert!(list[0].get("quote").is_none(), "{}", list[0]);
}
