use serde_json::{json, Value};

use super::*;

pub(crate) fn finding(file: &str, line: u64, severity: &str, title: &str) -> Value {
    let mut finding = json!({
        "file": file, "line": line, "severity": severity, "axis": "security",
        "title": title, "description": "why it matters", "evidence": "the quoted line",
        "agent": "claude", "persona": "devflow-security",
    });
    if matches!(severity, "critical" | "high") {
        finding["poc"] = json!("curl -d '<script>' /x");
    }
    finding
}

pub(crate) fn answer(agent: &str, persona: &str, findings: Vec<Value>) -> Value {
    let findings: Vec<Value> = findings
        .into_iter()
        .map(|mut finding| {
            finding["agent"] = json!(agent);
            finding["persona"] = json!(persona);
            finding
        })
        .collect();
    json!({
        "version": 1, "card": "card_1", "base": "b", "head": "h",
        "reviewers": [{ "agent": agent, "persona": persona }],
        "verdict": "approve",
        "findings": findings,
        "done_well": [format!("{agent} liked the tests")],
        "verification": { "tests": "ran them", "evidence": "the checks are green" },
    })
}

fn sorted(list: &Value) -> Vec<String> {
    let mut names: Vec<String> = match list {
        Value::Array(items) => items
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
        Value::Object(fields) => fields.keys().cloned().collect(),
        _ => Vec::new(),
    };
    names.sort();
    names
}

/// The validator is written by hand: these are the places it must say what
/// the schema file says, read from the file itself.
#[test]
fn the_rules_here_are_the_schemas_own() {
    let schema: Value = serde_json::from_str(SCHEMA).expect("the schema is JSON");
    let finding = &schema["$defs"]["finding"];
    let mut required: Vec<String> = REQUIRED.iter().map(|one| (*one).to_owned()).collect();
    required.sort();
    assert_eq!(sorted(&finding["required"]), required);
    let mut fields: Vec<String> = FIELDS.iter().map(|one| (*one).to_owned()).collect();
    fields.sort();
    assert_eq!(sorted(&finding["properties"]), fields);
    let severities: Vec<&str> = Severity::ALL.iter().map(|one| one.word()).collect();
    assert_eq!(finding["properties"]["severity"]["enum"], json!(severities));
    assert_eq!(finding["properties"]["axis"]["enum"], json!(AXES));
    assert_eq!(
        sorted(&schema["required"]),
        [
            "done_well",
            "findings",
            "reviewers",
            "verdict",
            "verification",
            "version"
        ]
    );
}

#[test]
fn a_reviewers_answer_is_read_through_prose_and_a_fence() {
    let said = format!(
        "Here is the review:\n```json\n{}\n```\n",
        answer(
            "codex",
            "devflow-security",
            vec![finding("a.rs", 3, "low", "a name")]
        )
    );
    let read = read_answer(&said).expect("a good answer");
    assert_eq!(read["findings"][0]["file"], "a.rs");
}

/// Each answer breaks one rule of the schema, and each is refused saying so.
#[test]
fn output_that_breaks_the_schema_is_refused_with_what_breaks_it() {
    let good = answer(
        "claude",
        "devflow-security",
        vec![finding("a.rs", 3, "high", "xss")],
    );
    assert!(problems(&good).is_empty(), "{:?}", problems(&good));
    let broken = |change: &dyn Fn(&mut Value)| {
        let mut said = good.clone();
        change(&mut said);
        read_answer(&said.to_string()).expect_err("refused")
    };
    let no_poc = broken(&|said| {
        said["findings"][0]
            .as_object_mut()
            .expect("finding")
            .remove("poc");
    });
    assert!(no_poc.contains("needs a `poc`"), "{no_poc}");
    let severity = broken(&|said| said["findings"][0]["severity"] = json!("blocker"));
    assert!(severity.contains("severity"), "{severity}");
    let extra = broken(&|said| said["findings"][0]["confidence"] = json!(0.9));
    assert!(extra.contains("confidence"), "{extra}");
    let line = broken(&|said| said["findings"][0]["line"] = json!(0));
    assert!(line.contains("line"), "{line}");
    let well = broken(&|said| said["done_well"] = json!([]));
    assert!(well.contains("done_well"), "{well}");
    let axis = broken(&|said| said["findings"][0]["axis"] = json!("style"));
    assert!(axis.contains("axis"), "{axis}");
    assert!(read_answer("I found nothing worth saying.").is_err());
    assert!(read_answer("{ \"version\": 1, ").is_err());
}

#[test]
fn an_answer_is_signed_by_who_gave_it_and_carries_nothing_devpit_sets() {
    let mut said = answer(
        "claude",
        "devflow-security",
        vec![finding("a.rs", 3, "low", "x")],
    );
    said["findings"][0]["agent"] = json!("someone else");
    said["findings"][0]["false_positive"] = json!(true);
    said["findings"][0]["anchor"] = json!("added");
    let signed = signed(said, "codex", "devflow-security");
    assert_eq!(
        signed["reviewers"],
        json!([{ "agent": "codex", "persona": "devflow-security" }])
    );
    assert_eq!(signed["findings"][0]["agent"], "codex");
    assert!(signed["findings"][0].get("false_positive").is_none());
    assert!(signed["findings"][0].get("anchor").is_none());
}

/// A headless reviewer that left out the names devpit fills was refused, and
/// its whole review was lost (B15).
#[test]
fn a_reviewer_devpit_ran_is_not_refused_for_the_names_devpit_fills() {
    let mut said = answer(
        "claude",
        "devflow-security",
        vec![finding("a.rs", 3, "medium", "fails open")],
    );
    for key in ["agent", "persona"] {
        said["findings"][0]
            .as_object_mut()
            .expect("finding")
            .remove(key);
    }
    said.as_object_mut().expect("answer").remove("reviewers");
    let read = read_signed(&said.to_string(), "claude", "devflow-security").expect("accepted");
    assert_eq!(read["findings"][0]["persona"], "devflow-security");
    said["findings"][0]["severity"] = json!("blocker");
    let refused = read_signed(&said.to_string(), "claude", "devflow-security")
        .expect_err("another break is still refused");
    assert!(refused.contains("severity"), "{refused}");
    assert!(read_signed("not json", "claude", "devflow-security").is_err());
}

fn all_of(answers: &[Value]) -> (Vec<Value>, Vec<Source>) {
    let all = answers
        .iter()
        .flat_map(|answer| answer["findings"].as_array().cloned().unwrap_or_default())
        .collect();
    let sources = answers
        .iter()
        .map(|answer| Source {
            agent: answer["reviewers"][0]["agent"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
            persona: answer["reviewers"][0]["persona"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
        })
        .collect();
    (all, sources)
}

/// Three reviewers on one axis: the problem two of them found is kept once,
/// the worse of its two severities, saying 2 of 3; the one only the third
/// found says 1 of 3.
#[test]
fn the_same_problem_from_two_of_three_reviewers_is_kept_once_saying_so() {
    let persona = "devflow-security";
    let answers = [
        answer(
            "claude",
            persona,
            vec![finding("src/app.rs", 10, "high", "Shell injection in open")],
        ),
        answer(
            "codex",
            persona,
            vec![{
                let mut one = finding(
                    "src/app.rs",
                    9,
                    "critical",
                    "Shell injection when opening a link",
                );
                one["end_line"] = json!(12);
                one
            }],
        ),
        answer(
            "cursor",
            persona,
            vec![finding("src/store.rs", 40, "low", "Unused import")],
        ),
    ];
    let (all, sources) = all_of(&answers);
    let groups = grouped(&all, &|one, other| alike(&all[one], &all[other]));
    let merged = merged(&all, &groups, &sources);
    assert_eq!(merged.len(), 2, "{merged:#?}");
    assert_eq!(merged[0]["severity"], "critical");
    assert_eq!(merged[0]["agreement"], "2 of 3");
    assert_eq!(
        merged[0]["found_by"],
        json!([
            { "agent": "claude", "persona": persona },
            { "agent": "codex", "persona": persona }
        ])
    );
    assert_eq!(merged[1]["agreement"], "1 of 3");
    for finding in &merged {
        let mut wrapped = answer("x", persona, Vec::new());
        wrapped["findings"] = json!([finding]);
        assert!(problems(&wrapped).is_empty(), "{:?}", problems(&wrapped));
    }
}

#[test]
fn findings_are_one_only_in_the_same_file_and_axis_on_lines_that_meet() {
    let one = finding("a.rs", 10, "high", "Shell injection");
    let mut other_axis = one.clone();
    other_axis["axis"] = json!("spec");
    let mut far = one.clone();
    far["line"] = json!(30);
    let mut elsewhere = one.clone();
    elsewhere["file"] = json!("b.rs");
    for other in [other_axis, far, elsewhere] {
        assert!(!candidates(&one, &other), "{other}");
        assert!(!alike(&one, &other));
    }
    let worded_apart = finding("a.rs", 10, "high", "Missing test for rename");
    assert!(candidates(&one, &worded_apart));
    assert!(!alike(&one, &worded_apart), "the titles share nothing");
}

#[test]
fn jev_consolidates_only_where_decisions_answers_and_a_model_pass_needs_two_answers() {
    assert_eq!(consolidation(Consolidate::Jev, true, 1), Consolidate::Jev);
    assert_eq!(
        consolidation(Consolidate::Jev, false, 3),
        Consolidate::Agent
    );
    assert_eq!(
        consolidation(Consolidate::Jev, false, 1),
        Consolidate::Nothing
    );
    assert_eq!(
        consolidation(Consolidate::Agent, true, 2),
        Consolidate::Agent
    );
    assert_eq!(
        consolidation(Consolidate::Agent, true, 1),
        Consolidate::Nothing
    );
    assert_eq!(
        consolidation(Consolidate::Nothing, true, 3),
        Consolidate::Nothing
    );
}

#[test]
fn the_model_pass_answers_which_findings_are_one_and_nothing_out_of_range() {
    let same = agent_same("Sure: {\"same\": [[0, 2], [1, 3]]}", 4).expect("read");
    assert_eq!(same.len(), 2);
    assert!(same[0].contains(&2));
    assert_eq!(agent_same("{\"same\": [[0, 9]]}", 4), None);
    assert_eq!(agent_same("no idea", 4), None);
    let all = [
        finding("a.rs", 1, "low", "x"),
        finding("a.rs", 1, "low", "y"),
        finding("b.rs", 1, "low", "z"),
    ];
    let asked = agent_prompt(&all);
    assert!(asked.contains("0. [security] low a.rs:1-1"), "{asked}");
    assert!(
        !asked.contains("b.rs"),
        "a finding alone is not asked about"
    );
}

#[test]
fn a_critical_finding_blocks_until_the_person_calls_it_a_false_positive() {
    let block_on = [Severity::Critical, Severity::High];
    let mut list = vec![
        finding("a.rs", 1, "critical", "x"),
        finding("a.rs", 9, "low", "y"),
    ];
    assert_eq!(verdict(&list, &block_on, Verify::Off), "request_changes");
    assert_eq!(blocking(&list, &block_on, Verify::Off).len(), 1);
    list[0]["false_positive"] = json!(true);
    assert_eq!(verdict(&list, &block_on, Verify::Off), "approve");
    assert_eq!(
        verdict(
            &[finding("a.rs", 1, "high", "x")],
            &[Severity::Critical],
            Verify::Off
        ),
        "approve"
    );
}

#[test]
fn the_persons_false_positive_stays_on_the_finding_when_the_list_is_made_again() {
    let mut before = finding("a.rs", 4, "high", "x");
    before["false_positive"] = json!(true);
    let mut again = vec![
        finding("a.rs", 4, "high", "x"),
        finding("a.rs", 4, "high", "y"),
    ];
    carried(&mut again, &[before]);
    assert_eq!(again[0]["false_positive"], true);
    assert!(again[1].get("false_positive").is_none());
}

/// A re-review read only the delta: what blocked before is the reviewers'
/// to find again, the rest still stands and says where it came from.
#[test]
fn a_rereview_carries_what_did_not_block_and_names_the_run_it_was_found_in() {
    let block_on = [Severity::Critical, Severity::High];
    let mut called_off = finding("a.rs", 2, "high", "called off");
    called_off["false_positive"] = json!(true);
    let mut older = finding("c.rs", 3, "info", "older");
    older["carried_from"] = json!("20261001T000000Z");
    let previous = vec![
        finding("a.rs", 1, "critical", "shell injection"),
        finding("a.rs", 9, "low", "a long name"),
        finding("b.rs", 5, "medium", "said again"),
        called_off,
        older,
    ];
    let mut merged = vec![finding("b.rs", 5, "medium", "said again here")];
    carried_over(
        &mut merged,
        &previous,
        &block_on,
        Verify::Off,
        "20261014T120000Z",
    );
    let titles: Vec<&str> = merged
        .iter()
        .filter_map(|one| one["title"].as_str())
        .collect();
    assert_eq!(
        titles,
        ["said again here", "a long name", "called off", "older"]
    );
    assert!(merged[0].get("carried_from").is_none());
    assert_eq!(merged[1]["carried_from"], "20261014T120000Z");
    assert_eq!(merged[3]["carried_from"], "20261001T000000Z");
    assert_eq!(verdict(&merged, &block_on, Verify::Off), "approve");
    assert!(line_of(&merged[1], Verify::Off).ends_with(" — carried from run 20261014T120000Z"));
    let report = json!({
        "version": 1, "reviewers": [{ "agent": "claude", "persona": "devflow-spec" }],
        "verdict": "approve", "findings": merged, "done_well": ["small"],
        "verification": { "tests": "t", "evidence": "e" },
    });
    assert!(problems(&report).is_empty(), "{:?}", problems(&report));
    let signed = signed(report, "claude", "devflow-spec");
    assert!(
        signed["findings"][1].get("carried_from").is_none(),
        "devflow's to say, never a reviewer's"
    );
}

#[test]
fn the_headline_counts_what_still_stands() {
    let mut list = vec![
        finding("a.rs", 1, "critical", "x"),
        finding("a.rs", 9, "high", "y"),
    ];
    list[1]["false_positive"] = json!(true);
    let said = json!({ "verdict": "request_changes", "findings": list });
    assert_eq!(
        headline(&said),
        "[devflow] review: 1 findings (1 critical, 0 high) · verdict: request_changes"
    );
}

fn signed_one(finding: Value) -> Value {
    let said = answer("claude", "devflow-spec", vec![finding]);
    read_signed(&said.to_string(), "claude", "devflow-spec").expect("accepted")["findings"][0]
        .clone()
}

/// A missing test, a written rule or a style point cannot block a card on its
/// own: the ecopar review held a card for a test helper's panic.
#[test]
fn what_is_short_of_a_defect_is_held_to_its_ceiling_saying_why() {
    let mut missing = finding("src/pay.go", 40, "high", "no test for the mixed day");
    missing["kind"] = json!("missing_test");
    let read = signed_one(missing);
    assert_eq!(read["severity"], "medium");
    assert_eq!(read["capped"]["from"], "high");
    assert!(text(&read["capped"], "why").contains("missing test"));

    for file in [
        "pay/premiacao_test.go",
        "tests/PayTest.php",
        "web/src/pay.test.ts",
    ] {
        let read = signed_one(finding(file, 89, "high", "panics in a helper"));
        assert_eq!(read["severity"], "low", "{file}");
    }
    let mut defect = finding(
        "pay/premiacao_test.go",
        89,
        "high",
        "the test can never fail",
    );
    defect["kind"] = json!("defect");
    assert_eq!(signed_one(defect)["severity"], "high");

    let mut grep = finding("src/a.rs", 3, "high", "rule broken");
    grep["poc"] = json!("git grep -n unwrap src/");
    assert_eq!(signed_one(grep)["severity"], "medium");
}

#[test]
fn a_finding_without_a_kind_keeps_its_severity() {
    let read = signed_one(finding("src/a.rs", 3, "high", "xss"));
    assert_eq!(read["severity"], "high");
    assert!(read.get("capped").is_none());
    let mut low = finding("src/a.rs", 3, "low", "a name");
    low["kind"] = json!("style");
    assert!(signed_one(low).get("capped").is_none());
}

#[test]
fn a_kind_the_schema_does_not_name_is_refused() {
    let mut odd = finding("src/a.rs", 3, "low", "a name");
    odd["kind"] = json!("nit");
    let said = answer("claude", "devflow-spec", vec![odd]);
    let refused = read_signed(&said.to_string(), "claude", "devflow-spec").expect_err("refused");
    assert!(refused.contains("kind"), "{refused}");
}

/// Two changed files, one added, one deleted and one binary: what the
/// anchors below are read against.
const DIFF: &str = "diff --git a/src/app.rs b/src/app.rs
index 1111111..2222222 100644
--- a/src/app.rs
+++ b/src/app.rs
@@ -1,3 +1,4 @@ fn main() {
 fn main() {
-    old();
+    open(link);
+    log(link);
 }
@@ -20,3 +21,3 @@ fn other() {
 a
-b
+c
 d
diff --git a/src/new.rs b/src/new.rs
new file mode 100644
--- /dev/null
+++ b/src/new.rs
@@ -0,0 +1,2 @@
+++ x
+fn x() {}
diff --git a/src/gone.rs b/src/gone.rs
deleted file mode 100644
--- a/src/gone.rs
+++ /dev/null
@@ -1,2 +0,0 @@
-a
-b
diff --git a/logo.png b/logo.png
Binary files a/logo.png and b/logo.png differ
";

#[test]
fn a_diff_is_read_into_its_hunks_and_the_lines_it_added() {
    let read = diffed(DIFF);
    assert_eq!(
        read.keys().collect::<Vec<_>>(),
        ["logo.png", "src/app.rs", "src/new.rs"],
        "a deleted file is not on the new side"
    );
    assert_eq!(read["src/app.rs"].hunks, [(1, 4), (21, 23)]);
    assert_eq!(read["src/app.rs"].added, [(2, 3), (22, 22)]);
    // `+++ x` is an added line inside a hunk, not a file header.
    assert_eq!(read["src/new.rs"].added, [(1, 2)]);
    assert_eq!(read["logo.png"], Diffed::default());
}

/// The line counts at HEAD the fixture's findings are held to.
fn at_head(file: &str) -> Result<Option<usize>, String> {
    match file {
        "src/app.rs" => Ok(Some(30)),
        "src/new.rs" => Ok(Some(2)),
        "src/other.rs" => Ok(Some(50)),
        "src/gone.rs" => Ok(None),
        _ => Err("larger than 8192 KB".to_owned()),
    }
}

#[test]
fn findings_are_anchored_where_the_diff_and_head_put_them() {
    let cases = [
        ("src/app.rs", 2, "added"),
        ("src/app.rs", 3, "added"),
        ("src/app.rs", 22, "added"),
        ("src/new.rs", 1, "added"),
        ("src/app.rs", 1, "context"),
        ("src/app.rs", 23, "context"),
        ("src/app.rs", 10, "outside_hunk"),
        ("logo.png", 1, "outside_hunk"),
        ("src/other.rs", 7, "not_in_diff"),
        ("src/huge.rs", 99_999, "not_in_diff"),
        ("src/app.rs", 31, "beyond_eof"),
        ("src/other.rs", 51, "beyond_eof"),
        ("src/gone.rs", 1, "beyond_eof"),
    ];
    let mut list: Vec<Value> = cases
        .iter()
        .map(|(file, line, _)| finding(file, *line, "low", &format!("{file}:{line}")))
        .collect();
    let asked = std::cell::RefCell::new(Vec::new());
    let lines_at = |file: &str| {
        asked.borrow_mut().push(file.to_owned());
        at_head(file)
    };
    let dropped = anchored(&mut list, &diffed(DIFF), &lines_at);

    let kept: Vec<(String, u64, String)> = list
        .iter()
        .map(|one| {
            (
                text(one, "file").to_owned(),
                one["line"].as_u64().unwrap_or_default(),
                text(one, "anchor").to_owned(),
            )
        })
        .collect();
    let expected: Vec<(String, u64, String)> = cases
        .iter()
        .filter(|(_, _, anchor)| *anchor != "beyond_eof")
        .map(|(file, line, anchor)| ((*file).to_owned(), *line, (*anchor).to_owned()))
        .collect();
    assert_eq!(kept, expected);
    let reasons: Vec<&str> = dropped.iter().map(|one| text(one, "reason")).collect();
    assert_eq!(
        reasons,
        [
            "line 31 is past the end of src/app.rs, which has 30 lines at HEAD",
            "line 51 is past the end of src/other.rs, which has 50 lines at HEAD",
            "src/gone.rs is not a file at HEAD",
        ]
    );
    assert_eq!(dropped[2]["title"], "src/gone.rs:1");
    assert_eq!(dropped[2]["agent"], "claude");
    let mut asked = asked.into_inner();
    let all = asked.len();
    asked.dedup();
    assert_eq!(all, asked.len(), "HEAD is asked once per file: {asked:?}");
    assert!(
        !asked.iter().any(|file| file == "src/new.rs"),
        "a line in a hunk needs no count"
    );
}

#[test]
fn a_finding_beyond_the_end_of_its_file_is_taken_out_with_why() {
    let mut list = vec![
        finding("src/app.rs", 200, "high", "past the end"),
        finding("src/other.rs", 7, "low", "elsewhere"),
    ];
    let dropped = anchored(&mut list, &diffed(DIFF), &at_head);
    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["anchor"], "not_in_diff");
    assert_eq!(dropped.len(), 1);
    assert!(text(&dropped[0], "reason").contains("past the end of src/app.rs"));
    let held = answer("claude", "devflow-spec", list);
    assert!(problems(&held).is_empty(), "{:?}", problems(&held));
}

#[test]
fn an_anchor_is_one_devpit_names() {
    let mut odd = finding("src/a.rs", 3, "low", "a name");
    odd["anchor"] = json!("nearby");
    assert!(problems(&answer("claude", "devflow-spec", vec![odd]))
        .iter()
        .any(|wrong| wrong.contains("anchor")));
}

#[test]
fn the_comment_names_one_place_once_across_its_axes() {
    let on = |axis: &str, file: &str, line: u64, title: &str| {
        let mut one = finding(file, line, "low", title);
        one["axis"] = json!(axis);
        one
    };
    let list = [
        on("spec", "a.rs", 3, "not what the card asks"),
        on("spec", "a.rs", 3, "and a second spec problem"),
        on("standards", "a.rs", 3, "breaks the rule"),
        on("security", "a.rs", 3, "injects"),
        on("standards", "a.rs", 9, "a name"),
        on("security", "b.rs", 1, "a secret"),
    ];
    let items = listed(&list, Verify::Off);
    assert_eq!(
        items,
        [
            vec![
                "- low `a.rs:3` [spec+standards+security] not what the card asks",
                "- low `a.rs:3` and a second spec problem",
            ],
            vec!["- low `a.rs:9` a name"],
            vec!["- low `b.rs:1` a secret"],
        ]
    );
}

/// The person's word is kept beside Jev's, so calibration compares the two;
/// bringing back a finding Jev set aside overrules it.
#[test]
fn the_persons_word_on_a_finding_is_kept_beside_jevs() {
    let mut judged = finding("src/a.rs", 3, "low", "x");
    judged["jev"] = json!({ "decision": "dcn_1", "outcome": "fail", "set_aside": true });
    person_said(&mut judged, true);
    assert_eq!(judged["false_positive"], true);
    assert_eq!(judged["jev"]["person_verdict"], "fail");
    person_said(&mut judged, false);
    assert!(judged.get("false_positive").is_none());
    assert_eq!(judged["jev"]["person_verdict"], "pass");
    assert_eq!(judged["jev"]["set_aside"], false);
    assert_eq!(judged["jev"]["overruled"], true);
    assert!(standing(&judged));

    let mut unjudged = finding("src/a.rs", 3, "low", "x");
    person_said(&mut unjudged, true);
    assert!(
        unjudged.get("jev").is_none(),
        "nothing of Jev's to sit beside"
    );
}

fn ran(mut finding: Value, result: &str) -> Value {
    finding["verified"] = json!({ "result": result, "evidence": "staging: curl answered 500" });
    finding
}

#[test]
fn with_verify_required_an_unconfirmed_high_counts_as_medium_and_says_why() {
    let block_on = [Severity::Critical, Severity::High];
    let unverified = finding("a.rs", 1, "high", "x");
    for high in [unverified.clone(), ran(unverified.clone(), "not_run")] {
        let list = [high];
        assert_eq!(verdict(&list, &block_on, Verify::Required), "approve");
        assert_eq!(
            weighed(&list[0], Verify::Required).0,
            Some(Severity::Medium)
        );
        let said = line_of(&list[0], Verify::Required);
        assert!(said.contains("so it counts as medium"), "{said}");
    }
    assert!(line_of(&unverified, Verify::Required).contains("— not verified —"));
    // A critical needs no PoC run to keep blocking.
    let critical = [finding("a.rs", 1, "critical", "x")];
    assert_eq!(
        verdict(&critical, &block_on, Verify::Required),
        "request_changes"
    );
}

#[test]
fn with_verify_required_a_refuted_high_is_cleared_and_a_confirmed_one_blocks() {
    let block_on = [Severity::Critical, Severity::High, Severity::Medium];
    let high = finding("a.rs", 1, "high", "x");
    let refuted = [ran(high.clone(), "refuted")];
    assert_eq!(verdict(&refuted, &block_on, Verify::Required), "approve");
    assert!(line_of(&refuted[0], Verify::Required).contains("refuted in staging"));
    let confirmed = [ran(high, "confirmed")];
    assert_eq!(
        verdict(&confirmed, &block_on, Verify::Required),
        "request_changes"
    );
    let said = line_of(&confirmed[0], Verify::Required);
    assert!(
        said.contains("— confirmed in staging: curl answered 500"),
        "{said}"
    );
    assert!(!said.contains("counts as"), "{said}");
}

#[test]
fn with_verify_off_or_advise_the_verdict_is_todays() {
    let block_on = [Severity::Critical, Severity::High];
    let high = finding("a.rs", 1, "high", "x");
    for verify in [Verify::Off, Verify::Advise] {
        for list in [[high.clone()], [ran(high.clone(), "refuted")]] {
            assert_eq!(verdict(&list, &block_on, verify), "request_changes");
        }
    }
    assert!(!line_of(&high, Verify::Off).contains("verified"));
    assert!(line_of(&high, Verify::Advise).ends_with("— not verified"));
}

#[test]
fn a_poc_run_is_kept_at_any_severity_and_carried_with_it() {
    let mut list = vec![
        finding("a.rs", 1, "high", "x"),
        finding("a.rs", 9, "low", "y"),
    ];
    let run = |finding: u64, result: &str| json!({ "finding": finding, "result": result, "evidence": "local" });
    verified_on(&mut list, &[run(0, "confirmed")]).expect("a high");
    assert_eq!(list[0]["verified"]["result"], "confirmed");
    verified_on(&mut list, &[run(1, "confirmed")]).expect("a low has a PoC too");
    assert_eq!(list[1]["verified"]["result"], "confirmed");
    assert!(verified_on(&mut list, &[run(2, "confirmed")])
        .expect_err("past the end")
        .contains("from 0 to 1"));
    let mut wrong = list[0].clone();
    wrong["verified"]["result"] = json!("maybe");
    let mut problems = Vec::new();
    finding_problems(&wrong, "findings.0", &mut problems);
    assert!(
        problems[0].contains("`findings.0.verified`"),
        "{problems:?}"
    );
    let mut again = vec![finding("a.rs", 1, "high", "x")];
    carried(&mut again, &list);
    assert_eq!(again[0]["verified"], list[0]["verified"]);
}

/// A confirmed finding is what a PoC showed: never held to a ceiling, never
/// counted lower, its exploit kept whatever its severity, and still only
/// `block_on` decides what holds.
#[test]
fn a_confirmed_finding_is_never_lowered_and_only_block_on_holds() {
    let block_on = [Severity::Critical, Severity::High];
    let mut searched = finding("a.rs", 4, "high", "SSRF to any stored URL");
    searched["poc"] = json!("git grep -n fetch src/");
    let mut list = vec![
        signed_one(searched),
        finding("a.rs", 9, "medium", "Body drained past the limit"),
    ];
    assert_eq!(list[0]["severity"], "medium", "a search is not a PoC");
    let run = |finding: u64| json!({ "finding": finding, "result": "confirmed", "evidence": "red in run 2", "test": format!("exploit {finding}") });
    verified_on(&mut list, &[run(0), run(1)]).expect("confirmed");
    assert_eq!(
        list[0]["severity"], "high",
        "the PoC showed it: {}",
        list[0]
    );
    assert!(list[0].get("capped").is_none());
    assert_eq!(weighed(&list[0], Verify::Required).0, Some(Severity::High));
    assert!(blocks(&list[0], &block_on, Verify::Required));
    assert!(
        !blocks(&list[1], &block_on, Verify::Required),
        "a confirmed medium holds nothing"
    );
    let kept: Vec<Value> = exploits(&list)
        .iter()
        .map(|one| one["test"].clone())
        .collect();
    assert_eq!(
        kept,
        [json!("exploit 0"), json!("exploit 1")],
        "every confirmed exploit stays a regression test"
    );
}

/// The attack's reading and a reviewer on the same problem stay one
/// finding that still says the attack found it: the attack's severity holds
/// only with proof, the reviewer's own word holds at its own severity.
#[test]
fn an_attack_finding_merged_with_a_reviewers_keeps_its_origin() {
    let block_on = [Severity::Critical, Severity::High];
    let mut attacked = answer(
        "claude",
        "devflow-security",
        vec![finding(
            "src/fetch.rs",
            45,
            "high",
            "Calendar tool posts to any stored URL",
        )],
    );
    from_attack(&mut attacked);
    let reviewed = |severity: &str| {
        answer(
            "claude",
            "devflow-security",
            vec![finding(
                "src/fetch.rs",
                45,
                severity,
                "Integration posts to any stored URL from inside",
            )],
        )
    };
    let merge = |reviewer: Value| {
        let answers = [attacked.clone(), reviewer];
        let (all, sources) = all_of(&answers);
        let groups = grouped(&all, &|one, other| same_problem(&all[one], &all[other]));
        merged(&all, &groups, &sources)
    };
    let merged = merge(reviewed("medium"));
    assert_eq!(merged.len(), 1, "{merged:#?}");
    let one = &merged[0];
    assert_eq!(one["origin"], "attack", "{one}");
    assert_eq!(one["severity"], "high");
    assert_eq!(one["reviewed"]["severity"], "medium");
    assert_eq!(one["found_by"][0]["origin"], "attack");
    assert_eq!(one["agreement"], "2 of 2");
    assert!(
        !blocks(one, &block_on, Verify::Off),
        "an unproven high is not laundered"
    );
    assert_eq!(left(&merged).len(), 1, "it is followed up");
    let mut wrapped = answer("x", "devflow-security", Vec::new());
    wrapped["findings"] = json!([one]);
    assert!(problems(&wrapped).is_empty(), "{:?}", problems(&wrapped));
    let merged = merge(reviewed("high"));
    assert!(
        blocks(&merged[0], &block_on, Verify::Off),
        "the reviewer's high holds without proof"
    );
    assert!(left(&merged).is_empty());
}

/// Two readings of the same line on the same axis, one the attack's, are
/// one problem however each titled it; two reviewers' are not.
#[test]
fn an_attack_and_a_reviewer_on_the_same_line_are_one_problem() {
    let mut attacked = finding("a.rs", 103, "medium", "Redirect bodies keep downloading");
    attacked["end_line"] = json!(116);
    attacked["origin"] = json!("attack");
    let reviewer = finding("a.rs", 103, "low", "Responses are drained after return");
    assert!(!alike(&attacked, &reviewer), "the titles share too little");
    assert!(same_problem(&attacked, &reviewer));
    assert!(same_problem(&reviewer, &attacked));
    let other_reviewer = finding("a.rs", 103, "low", "Unbounded timer");
    assert!(
        !same_problem(&reviewer, &other_reviewer),
        "two reviewers need alike titles"
    );
    let mut elsewhere = reviewer.clone();
    elsewhere["line"] = json!(110);
    assert!(
        !same_problem(&attacked, &elsewhere),
        "another line, another title"
    );
}

/// A range already in production is followed up while anything at
/// `block_on` stands, proven or not, or while an axis is still unread.
#[test]
fn a_retro_with_an_unverified_high_or_a_pending_persona_is_followed_up() {
    let block_on = [Severity::Critical, Severity::High];
    let high = [finding("a.rs", 1, "high", "SSRF")];
    assert_eq!(
        verdict_of(&high, &block_on, Verify::Required, true),
        "follow_up"
    );
    let mut attacked = high.clone();
    attacked[0]["origin"] = json!("attack");
    assert_eq!(
        verdict_of(&attacked, &block_on, Verify::Off, true),
        "follow_up"
    );
    let refuted = [ran(high[0].clone(), "refuted")];
    assert_eq!(
        verdict_of(&refuted, &block_on, Verify::Required, true),
        "approve"
    );
    let pending = ["devflow-spec".to_owned()];
    assert_eq!(retro_verdict(&[], &block_on, &pending), "follow_up");
    assert_eq!(retro_verdict(&[], &block_on, &[]), "approve");
}

#[test]
fn the_old_side_of_each_hunk_is_what_the_delta_touched() {
    let read = touched(DIFF);
    assert_eq!(
        read["src/app.rs"],
        [(2, 2), (21, 21)],
        "context is not touched"
    );
    assert_eq!(read["src/gone.rs"], [(1, 2)]);
    assert!(!read.contains_key("src/new.rs"), "no old side");
    let added = touched("--- a/a.rs\n+++ b/a.rs\n@@ -7,0 +8,2 @@\n+x\n+y\n");
    assert_eq!(
        added["a.rs"],
        [(7, 7)],
        "an insertion spans the line it follows"
    );
}

#[test]
fn a_carried_finding_the_delta_touched_is_kept_only_when_reported_again() {
    let at = |line: u64, severity: &str, title: &str| json!({ "file": "src/app.rs", "line": line, "axis": "standards", "severity": severity, "title": title });
    let previous = vec![
        at(1, "critical", "Shell injection in open"),
        at(2, "low", "Opener name is vague"),
        at(21, "low", "Loop counter shadowed"),
        at(40, "low", "Retry count is magic"),
        at(1, "low", "Main has no doc comment"),
        {
            let mut dismissed = at(2, "high", "Old call leaks a handle");
            dismissed["false_positive"] = json!(true);
            dismissed
        },
        {
            let mut older = at(21, "low", "Counter starts at one");
            older["carried_from"] = json!("run-0");
            older
        },
    ];
    let block_on = [Severity::Critical, Severity::High];
    let touched = touched(DIFF);
    let asked: Vec<&str> = rechecked(&previous, &block_on, Verify::Off, &touched)
        .iter()
        .map(|one| one["title"].as_str().unwrap_or_default())
        .collect();
    assert_eq!(
        asked,
        [
            "Shell injection in open",
            "Opener name is vague",
            "Loop counter shadowed"
        ]
    );
    let mut merged = vec![at(22, "low", "Loop counter shadowed")];
    let dropped = carried_over_since(
        &mut merged,
        &previous,
        &block_on,
        Verify::Off,
        "run-1",
        &touched,
    );
    let titles: Vec<&str> = merged
        .iter()
        .filter_map(|one| one["title"].as_str())
        .collect();
    assert_eq!(
        titles,
        [
            "Loop counter shadowed",
            "Retry count is magic",
            "Main has no doc comment",
            "Old call leaks a handle",
            "Counter starts at one"
        ],
        "context, a false positive and one carried before are carried as they were"
    );
    assert_eq!(merged[4]["carried_from"], "run-0");
    assert!(merged[0].get("carried_from").is_none(), "reported again");
    assert_eq!(merged[1]["carried_from"], "run-1");
    assert_eq!(dropped.len(), 1);
    assert_eq!(dropped[0]["title"], "Opener name is vague");
    assert_eq!(dropped[0]["reason"], FIXED_IN_DELTA);
    let mut merged = Vec::new();
    carried_over(&mut merged, &previous, &block_on, Verify::Off, "run-1");
    assert_eq!(merged.len(), 6, "with nothing touched every one is carried");
}

fn said(file: &str, extra: Value) -> Value {
    let mut one = json!({
        "file": file, "line": 3, "severity": "high", "axis": "security", "title": "Shell injection",
        "description": "a link reaches a shell", "evidence": "`run(link)`", "agent": "claude",
        "persona": "devflow-security", "poc": "x;true",
    });
    for (key, value) in extra.as_object().expect("extra") {
        one[key] = value.clone();
    }
    one
}

fn diffed_on(file: &str, added: (u64, u64)) -> BTreeMap<String, Diffed> {
    BTreeMap::from([(
        file.to_owned(),
        Diffed {
            added: vec![added],
            hunks: vec![added],
        },
    )])
}

#[test]
fn a_low_confidence_finding_is_shown_and_never_blocks() {
    let block_on = [Severity::Critical, Severity::High];
    let low = said("src/open.rs", json!({ "confidence": "low" }));
    assert!(!blocks(&low, &block_on, Verify::Off));
    assert!(line_of(&low, Verify::Off).contains("low confidence"));
    for sure in ["high", "medium"] {
        let one = said("src/open.rs", json!({ "confidence": sure }));
        assert!(blocks(&one, &block_on, Verify::Off), "{sure}");
    }
    assert!(blocks(
        &said("src/open.rs", json!({})),
        &block_on,
        Verify::Off
    ));
}

#[test]
fn a_pre_existing_finding_never_blocks_and_is_known_debt() {
    let block_on = [Severity::High];
    let before = said("src/open.rs", json!({ "change": "pre_existing" }));
    assert!(!blocks(&before, &block_on, Verify::Off));
    assert_eq!(known_debt(std::slice::from_ref(&before)).len(), 1);
    assert!(left(std::slice::from_ref(&before)).is_empty());
    for change in ["introduced", "reopened", "exposed"] {
        let one = said("src/open.rs", json!({ "change": change }));
        assert!(blocks(&one, &block_on, Verify::Off), "{change}");
        assert!(known_debt(std::slice::from_ref(&one)).is_empty());
    }
}

#[test]
fn a_finding_whose_quote_is_not_found_holds_nothing() {
    let one = said(
        "src/open.rs",
        json!({ "quote": { "result": "not_found", "reason": "gone" } }),
    );
    assert!(!blocks(&one, &[Severity::High], Verify::Off));
    assert!(line_of(&one, Verify::Off).contains("quote is not in the file"));
}

#[test]
fn introduced_outside_the_diff_is_read_as_exposed_or_pre_existing() {
    let diffed = diffed_on("src/route.rs", (10, 12));
    let mut list = vec![
        // In the diff: as said.
        said("src/route.rs", json!({})),
        // Outside it, naming a changed line that reaches it.
        said(
            "src/open.rs",
            json!({ "description": "the new route at src/route.rs:11 calls it" }),
        ),
        // Outside it, naming nothing the change added.
        said("src/open.rs", json!({ "change": "reopened" })),
        said(
            "src/open.rs",
            json!({ "change": "exposed", "evidence": "`run(link)` from src/route.rs:40" }),
        ),
        said("src/open.rs", json!({ "change": "pre_existing" })),
    ];
    attributed(&mut list, &diffed);
    let changes: Vec<&str> = list
        .iter()
        .map(|one| one["change"].as_str().unwrap_or("(as said)"))
        .collect();
    assert_eq!(
        changes,
        [
            "(as said)",
            "exposed",
            "pre_existing",
            "pre_existing",
            "pre_existing"
        ]
    );
    assert_eq!(list[1]["reattributed"]["from"], "introduced");
    assert_eq!(list[2]["reattributed"]["from"], "reopened");
    assert!(list[4].get("reattributed").is_none());
}

#[test]
fn a_new_finding_field_is_read_and_a_wrong_one_refused() {
    let wrong = |extra: Value| {
        let mut report = json!({
            "version": 1, "reviewers": [{ "agent": "claude", "persona": "devflow-security" }],
            "verdict": "approve", "done_well": [], "verification": { "tests": "-", "evidence": "-" },
        });
        report["findings"] = json!([said("src/open.rs", extra)]);
        problems(&report)
    };
    let base = wrong(json!({}));
    assert_eq!(
        wrong(json!({ "change": "exposed", "confidence": "high", "class": "sqli" })),
        base
    );
    assert!(wrong(json!({ "change": "maybe" })).len() > base.len());
    assert!(wrong(json!({ "confidence": "sure" })).len() > base.len());
    // What devflow sets, a reader's answer cannot.
    let signed = signed(
        json!({ "findings": [said("src/open.rs", json!({ "quote": { "result": "found" }, "raised": {} }))] }),
        "claude",
        "devflow-security",
    );
    assert!(signed["findings"][0].get("quote").is_none());
    assert!(signed["findings"][0].get("raised").is_none());
}

#[test]
fn two_findings_quoting_one_line_for_one_kind_are_one() {
    let at = |line: u64, extra: Value| {
        let mut one = said("src/open.rs", extra);
        one["quote"] = json!({ "result": "found", "line": line });
        one
    };
    // Lines said apart, titles apart: the quote is what they share.
    let mut far = at(3, json!({ "title": "Unescaped link", "line": 9 }));
    far["line"] = json!(9);
    assert!(fingerprinted(&at(3, json!({})), &far));
    assert_eq!(grouped(&[at(3, json!({})), far], &|_, _| false).len(), 1);
    // Another line, another kind, another class or axis: apart.
    assert!(!fingerprinted(&at(3, json!({})), &at(4, json!({}))));
    assert!(!fingerprinted(
        &at(3, json!({})),
        &at(3, json!({ "kind": "rule" }))
    ));
    assert!(!fingerprinted(
        &at(3, json!({ "class": "sqli" })),
        &at(3, json!({ "class": "ssrf" }))
    ));
    assert!(!fingerprinted(
        &at(3, json!({})),
        &at(3, json!({ "axis": "spec" }))
    ));
    // Not quoted, or the quote not found: nothing to fingerprint.
    assert!(!fingerprinted(
        &said("src/open.rs", json!({})),
        &said("src/open.rs", json!({}))
    ));
}

#[test]
fn a_confirmed_exploit_raises_a_finding_to_its_class_floor() {
    let mut list = vec![
        said(
            "src/db.rs",
            json!({ "severity": "medium", "class": "sqli", "poc": "" }),
        ),
        said(
            "src/db.rs",
            json!({ "severity": "medium", "class": "sqli", "poc": "" }),
        ),
    ];
    verified_on(
        &mut list,
        &[
            json!({ "finding": 0, "result": "confirmed", "evidence": "red", "test": "sqli_in_search" }),
            json!({ "finding": 1, "result": "refuted", "evidence": "green" }),
        ],
    )
    .expect("verified");
    assert_eq!(list[0]["severity"], "high");
    assert_eq!(list[0]["raised"]["why"], "raised to high: sqli floor");
    assert_eq!(list[1]["severity"], "medium");
}
