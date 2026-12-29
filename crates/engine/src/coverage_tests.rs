use serde_json::{json, Value};

use super::*;

const BLOCK_ON: [Severity; 2] = [Severity::Critical, Severity::High];

fn boundary(actors: &[String]) -> Coverage {
    seeded(&Seeds {
        diff: "",
        files: &["src/a.rs".to_owned()],
        boundary: true,
        threat_model: None,
        actors,
        block_on: &BLOCK_ON,
    })
}

#[test]
fn what_is_kept_follows_the_schema() {
    let mut coverage = boundary(&["admin".to_owned()]);
    coverage.cells[0].closed(State::Vulnerable, "r1/h1".to_owned(), "attack");
    coverage.cells[1].lines = Some((1, 3));
    let schema: Value = serde_json::from_str(SCHEMA).expect("the schema is JSON");
    let cell = &schema["$defs"]["cell"];
    let said = serde_json::to_value(&coverage).expect("coverage");
    for one in said["cells"].as_array().expect("cells") {
        let one = one.as_object().expect("a cell");
        for key in one.keys() {
            assert!(cell["properties"][key].is_object(), "{key}");
        }
        for key in cell["required"].as_array().expect("required") {
            assert!(one.contains_key(key.as_str().expect("a key")), "{key}");
        }
    }
    assert_eq!(schema["properties"]["cells"]["maxItems"], MOST_CELLS);
}

#[test]
fn a_run_reads_back_what_it_kept_and_keeps_none_without_cells() {
    let dir = tempfile::tempdir().expect("dir");
    let coverage = boundary(&[]);
    write(dir.path(), &coverage).expect("written");
    assert_eq!(read(dir.path()), Some(coverage));
    let empty = tempfile::tempdir().expect("dir");
    let none = Coverage {
        version: 1,
        cells: Vec::new(),
        left_out: 0,
        files: Vec::new(),
        said: Vec::new(),
        attacked: false,
    };
    write(empty.path(), &none).expect("nothing to write");
    assert!(!empty.path().join(COVERAGE).exists());
}

#[test]
fn a_cell_of_a_role_closes_only_on_a_hole_that_names_it() {
    let actors = ["member".to_owned(), "admin".to_owned()];
    let mut coverage = boundary(&actors);
    let hole = json!({ "id": "h1", "class": "authz", "file": "src/a.rs", "line": 3,
        "title": "a member reads another's order", "status": "confirmed" });
    attacked(
        &mut coverage,
        &json!({ "run": "r1", "attackers": [], "hypotheses": [hole] }),
    );
    let state = |actor: &str| {
        coverage
            .cells
            .iter()
            .find(|cell| cell.class == "authz" && cell.actor.as_deref() == Some(actor))
            .map(|cell| cell.state)
    };
    assert_eq!(state("member"), Some(State::Vulnerable));
    assert_eq!(state("admin"), Some(State::Open));
}

/// An answer with no hypothesis counts no round of the cells it left open.
#[test]
fn an_empty_answer_counts_no_round() {
    let mut coverage = boundary(&[]);
    let report = |found: u64| json!({ "run": "r1", "attackers": [{ "agent": "claude", "found": found }], "hypotheses": [] });
    attacked(&mut coverage, &report(0));
    assert!(coverage.cells.iter().all(|cell| cell.rounds == 0));
    attacked(&mut coverage, &report(1));
    assert!(coverage.cells.iter().all(|cell| cell.rounds == 1));
}

#[test]
fn an_item_crosses_a_boundary_by_its_abuse_case_or_a_sensitive_file() {
    let config = Config::default();
    let abuse = ["Abuse case: another user's id is refused".to_owned()];
    assert!(crosses("", &abuse, &config));
    assert!(crosses(
        "## Likely files\n\n- `src/auth/session.rs`\n",
        &[],
        &config
    ));
    assert!(!crosses(
        "## Likely files\n\n- `src/sum.rs`\n\nsrc/auth/session.rs\n",
        &[],
        &config
    ));
}

#[test]
fn a_boundary_names_a_file_by_its_whole_path() {
    let files = ["src/a.rs".to_owned()];
    let named =
        |line: &str| !named_by(&format!("## Trust boundaries\n\n{line}\n"), &files).is_empty();
    assert!(named("- `src/a.rs`: takes a request."));
    assert!(named("- the handler in src/a.rs."));
    assert!(!named("- lib/src/a.rs"));
    assert!(!named("- src/a.rs.bak"));
    assert!(named_by("## Notes\n\nsrc/a.rs\n", &files).is_empty());
}

#[test]
fn an_earlier_attacks_rounds_are_carried_to_the_same_hunk_moved() {
    let seeds = |start: u64| {
        let diff = format!(
            "--- a/a.py\n+++ b/a.py\n@@ -{start},0 +{start},1 @@\n+cursor.execute(\"SELECT \" + id)\n"
        );
        seeded(&Seeds {
            diff: &diff,
            files: &["a.py".to_owned()],
            boundary: false,
            threat_model: None,
            actors: &[],
            block_on: &BLOCK_ON,
        })
    };
    let mut earlier = seeds(4);
    attacked(
        &mut earlier,
        &json!({ "run": "r1", "attackers": [{ "found": 1 }], "hypotheses": [] }),
    );
    let mut now = seeds(9);
    assert_ne!(now.cells[0].id, earlier.cells[0].id);
    carried(&mut now, &earlier);
    assert_eq!(now.cells[0].rounds, 1);
    // An attacker that failed left nothing looked at: no round.
    let failed = json!({ "run": "r2", "attackers": [{ "reason": "timeout" }], "hypotheses": [] });
    attacked(&mut now, &failed);
    assert_eq!(now.cells[0].rounds, 1);
}

#[test]
fn a_re_review_keeps_what_the_one_before_closed_in_files_it_did_not_touch() {
    let of = |file: &str| {
        let diff = format!(
            "--- a/{file}\n+++ b/{file}\n@@ -4,0 +4,1 @@\n+cursor.execute(\"SELECT \" + id)\n"
        );
        seeded(&Seeds {
            diff: &diff,
            files: &[file.to_owned()],
            boundary: false,
            threat_model: None,
            actors: &[],
            block_on: &BLOCK_ON,
        })
    };
    let mut previous = of("a.py");
    previous.cells[0].closed(State::Clean, "a.py:4".to_owned(), "review");
    let mut now = of("b.py");
    kept_from(&mut now, &previous, "r1");
    reviewed(&mut now, &[], (&BLOCK_ON, Verify::Off));
    let states: Vec<State> = now.cells.iter().map(|cell| cell.state).collect();
    assert_eq!(states, [State::Open, State::Clean]);
    assert_eq!(now.cells[1].from.as_deref(), Some("r1"));
    // Touched again, it is read again.
    let mut again = of("a.py");
    kept_from(&mut again, &previous, "r1");
    assert_eq!(again.cells.len(), 1);
    assert_eq!(again.cells[0].state, State::Open);
    // The gate reads the whole change's cells off its runs.
    let whole = standing(of("a.py"), &[now]);
    assert_eq!(whole.cells[0].state, State::Clean);
}
