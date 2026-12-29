use super::*;

fn refused(text: &str) -> Invalid {
    parse(text).expect_err("refused")
}

#[test]
fn a_file_of_one_line_takes_every_default() {
    assert_eq!(parse("version: 2\n"), Ok(Config::default()));
    assert_eq!(
        parse("version: 1\n"),
        Ok(Config {
            version: V1,
            ..Config::default()
        })
    );
    let defaults = Config::default();
    assert!(!defaults.enabled);
    assert_eq!(defaults.stages.plan.approve, Approve::Person);
    assert_eq!(defaults.stages.completion.gate, "devflow-done");
    assert_eq!(
        defaults.review.block_on,
        [Severity::Critical, Severity::High]
    );
    assert_eq!(defaults.decisions.mode, Mode::Shadow);
}

/// A file a newer devpit wrote, with a field this one does not know, still
/// reads: the field is named with its line and left out, the rest kept.
#[test]
fn a_field_this_version_does_not_read_is_told_and_the_rest_is_read() {
    let text = "version: 1\nenabled: true\nstages:\n  plan:\n    aprove: person\n    requires: x\n";
    let read = parse(text).expect("still reads");
    assert!(read.enabled);
    assert_eq!(read.version, V1);
    let told = unread(text);
    assert_eq!(told.len(), 2);
    assert_eq!(told[0].line, Some(5));
    assert_eq!(told[0].field, "stages.plan.aprove");
    assert!(told[0].message.contains("enabled, approve"), "{}", told[0]);
    assert!(unread("version: 2\n").is_empty());
}

/// A change made through devpit is refused instead: its caller can fix it.
#[test]
fn a_change_naming_a_field_this_version_does_not_read_is_refused() {
    let invalid = from_json(&serde_json::json!({
        "version": 2, "stages": { "plan": { "aprove": "person" } }
    }))
    .expect_err("refused");
    assert_eq!(invalid.field, "stages.plan.aprove");
}

#[test]
fn a_word_outside_its_list_says_the_words_it_takes() {
    let invalid = refused("version: 1\ndecisions:\n  use: true\n  mode: strict\n");
    assert_eq!(invalid.line, Some(4));
    assert_eq!(invalid.field, "decisions.mode");
    assert!(invalid.message.contains("shadow, enforce"), "{invalid}");
    assert_eq!(
        invalid.to_string(),
        "line 4, `decisions.mode`: `strict` is not one of shadow, enforce"
    );
}

#[test]
fn the_version_is_required_and_only_one_this_devpit_knows_is_read() {
    assert_eq!(refused("enabled: true\n").field, "version");
    assert_eq!(refused("").field, "version");
    let later = refused("version: 3\n");
    assert_eq!((later.line, later.field.as_str()), (Some(1), "version"));
}

#[test]
fn a_check_is_named_once_and_runs_one_line() {
    let twice = refused(
        "version: 1\nstages:\n  execution:\n    checks:\n      - { name: unit, run: make test }\n      - { name: unit, run: cargo test }\n",
    );
    assert_eq!(twice.field, "stages.execution.checks.1.name");
    assert_eq!(twice.line, Some(6));
    let nameless = refused("version: 1\nstages:\n  execution:\n    checks:\n      - run: make\n");
    assert_eq!(nameless.field, "stages.execution.checks.0.name");
    let read = parse(
        "version: 1\nstages:\n  execution:\n    checks:\n      - name: e2e\n        run: pnpm e2e\n        report: junit\n        evidence: [screenshots, video]\n",
    )
    .expect("valid");
    assert_eq!(
        read.stages.execution.checks,
        [Check {
            name: "e2e".into(),
            run: "pnpm e2e".into(),
            report: Report::Junit,
            evidence: vec![Evidence::Screenshots, Evidence::Video],
            requires: None,
            exclusive: None,
        }]
    );
}

#[test]
fn the_e2e_folder_stays_inside_the_project() {
    for outside in ["/tmp/e2e", "../e2e", "specs/../../e2e", ".git/hooks"] {
        let text = format!("version: 1\nstages:\n  execution:\n    e2e_dir: {outside}\n");
        assert_eq!(
            refused(&text).field,
            "stages.execution.e2e_dir",
            "{outside}"
        );
    }
}

#[test]
fn a_reviewer_names_a_known_cli_and_a_persona() {
    let read = parse(
        "version: 1\nreview:\n  reviewers:\n    - agent: codex\n      persona: devflow-standards\n      model: gpt-5\n  block_on: [critical]\n",
    )
    .expect("valid");
    assert_eq!(read.review.reviewers[0].agent, Agent::Codex);
    assert_eq!(read.review.reviewers[0].model.as_deref(), Some("gpt-5"));
    assert_eq!(read.review.block_on, [Severity::Critical]);
    let unknown =
        refused("version: 1\nreview:\n  reviewers:\n    - agent: copilot\n      persona: x\n");
    assert_eq!(unknown.field, "review.reviewers.0.agent");
}

#[test]
fn several_reviewers_are_merged_as_they_are_unless_the_file_says_otherwise() {
    assert_eq!(
        parse("version: 1\n").expect("valid").review.consolidate,
        Consolidate::Nothing
    );
    let read = parse("version: 1\nreview:\n  consolidate: jev\n").expect("valid");
    assert_eq!(read.review.consolidate, Consolidate::Jev);
    let wrong = refused("version: 1\nreview:\n  consolidate: vote\n");
    assert_eq!(wrong.field, "review.consolidate");
    assert!(
        wrong.message.contains("jev, agent, none"),
        "{}",
        wrong.message
    );
}

#[test]
fn the_review_asks_for_no_poc_run_unless_the_file_says_verify() {
    let verify = |text: &str| parse(text).expect("valid").review.verify;
    assert_eq!(verify("version: 1\n"), Verify::Off);
    assert_eq!(verify("version: 2\n"), Verify::Off);
    assert_eq!(
        verify("version: 1\nreview:\n  verify: advise\n"),
        Verify::Advise
    );
    assert_eq!(
        verify("version: 2\nreview:\n  verify: required\n"),
        Verify::Required
    );
    let wrong = refused("version: 2\nreview:\n  verify: always\n");
    assert_eq!(wrong.field, "review.verify");
    assert!(wrong.message.contains("off, advise, required"), "{wrong}");
}

#[test]
fn the_review_is_scaled_only_when_the_file_asks() {
    let scale = |text: &str| parse(text).expect("valid").review.scale;
    let off = |text: &str| parse(text).expect("valid").review.scale_off;
    assert_eq!(scale("version: 2\n"), None);
    assert!(!off("version: 2\n"), "absent is not said off");
    assert_eq!(scale("version: 2\nreview:\n  scale: false\n"), None);
    assert!(off("version: 2\nreview:\n  scale: false\n"));
    assert!(!off("version: 2\nreview:\n  scale: true\n"));
    assert_eq!(
        scale("version: 2\nreview:\n  scale: true\n"),
        Some(crate::scale::Scale::default())
    );
    let own =
        scale("version: 2\nreview:\n  scale:\n    small_lines: 30\n    sensitive: [\"db/**\"]\n")
            .expect("on");
    assert_eq!(own.small_lines, 30);
    assert_eq!(own.sensitive, ["db/**"]);
    let wrong = refused("version: 2\nreview:\n  scale:\n    small_lines: 0\n");
    assert_eq!(wrong.field, "review.scale.small_lines");
}

#[test]
fn rubrics_are_named_per_stage() {
    let read =
        parse("version: 1\ndecisions:\n  rubrics:\n    completion: devflow-done\n").expect("valid");
    assert_eq!(read.decisions.rubrics["completion"], "devflow-done");
    assert_eq!(
        refused("version: 1\ndecisions:\n  rubrics:\n    shipping: x\n").field,
        "decisions.rubrics.shipping"
    );
}

#[test]
fn yaml_that_does_not_parse_says_its_line() {
    let invalid = refused("version: 1\nstages:\n  plan: [unclosed\n");
    assert!(invalid.line.is_some(), "{invalid}");
    assert_eq!(refused("version: 1\nversion: 1\n").line, Some(2));
}

#[test]
fn anchors_and_second_documents_are_not_read() {
    let anchored = refused("version: 1\nstages: &s\n  plan: { enabled: true }\nreview: *s\n");
    assert!(anchored.message.contains("anchors"), "{anchored}");
    let two = refused("version: 1\n---\nversion: 1\n");
    assert!(two.message.contains("one document"), "{two}");
}

#[test]
fn a_quoted_true_is_a_word_not_a_switch() {
    assert_eq!(refused("version: 1\nenabled: \"true\"\n").field, "enabled");
    assert!(parse("version: 1\nenabled: true\n").expect("valid").enabled);
}

#[test]
fn the_stages_switched_on_keep_their_order() {
    let read =
        parse("version: 1\nstages:\n  context: { enabled: false }\n  review: { enabled: false }\n")
            .expect("valid");
    // A file that names no attack stage runs none, as 0.5.x did.
    assert_eq!(
        read.stages_on(),
        ["briefing", "plan", "execution", "completion"]
    );
}

#[test]
fn a_card_releases_the_cards_waiting_on_it_once_done_unless_the_plan_says_its_gate() {
    let unblock_on = |text: &str| parse(text).expect("valid").unblock_on();
    assert_eq!(unblock_on("version: 1\n"), UnblockOn::Done);
    assert_eq!(unblock_on("version: 2\n"), UnblockOn::Done);
    let v1 = "version: 1\nstages:\n  plan:\n    unblock_on: gate\n";
    assert_eq!(unblock_on(v1), UnblockOn::Gate);
    let v2 = "version: 2\nstages:\n  - uses: builtin/plan\n    unblock_on: gate\n";
    assert_eq!(unblock_on(v2), UnblockOn::Gate);
    // Written back as it was said, in either version.
    for text in [v1, v2] {
        let config = parse(text).expect("valid");
        assert_eq!(
            parse(&crate::render::render(&config))
                .expect("rendered")
                .unblock_on(),
            UnblockOn::Gate
        );
        assert_eq!(from_json(&config.to_json()).expect("json"), config);
    }
    let wrong = refused("version: 1\nstages:\n  plan:\n    unblock_on: review\n");
    assert_eq!(wrong.field, "stages.plan.unblock_on");
    assert!(wrong.message.contains("done, gate"), "{wrong}");
    // Only the plan's.
    let told = unread("version: 1\nstages:\n  briefing:\n    unblock_on: gate\n");
    assert_eq!(told[0].field, "stages.briefing.unblock_on");
}

#[test]
fn a_stage_names_its_model_in_either_version_and_keeps_it_in_json() {
    let one =
        parse("version: 1\nstages:\n  execution:\n    model: small\n  review:\n    model: large\n")
            .expect("valid");
    assert_eq!(one.stages.execution.model.as_deref(), Some("small"));
    assert_eq!(one.stages.review.model.as_deref(), Some("large"));
    let two = parse(
        "version: 2\nmodels: quality\nstages:\n  - uses: builtin/plan\n    model: claude-opus-5-5\n  - uses: builtin/context\n    model: small\n  - uses: builtin/completion\n    model: default\n",
    )
    .expect("valid");
    assert_eq!(two.stages.plan.model.as_deref(), Some("claude-opus-5-5"));
    assert_eq!(two.stages.context.model.as_deref(), Some("small"));
    assert_eq!(two.stages.completion.model.as_deref(), Some("default"));
    assert_eq!(two.models, Some(Models::Quality));
    let json = two.to_json();
    assert_eq!(json["models"], "quality");
    assert_eq!(json["stages"][0]["model"], "claude-opus-5-5");
    assert_eq!(from_json(&json), Ok(two));
}

#[test]
fn a_model_that_is_not_a_word_is_refused_at_its_line_and_field() {
    let wrong = refused("version: 2\nstages:\n  - uses: builtin/execution\n    model: [small]\n");
    assert_eq!(wrong.field, "stages.execution.model");
    assert_eq!(wrong.line, Some(4));
    let preset = refused("version: 2\nmodels: cheap\n");
    assert_eq!(preset.field, "models");
    assert!(preset.message.contains("economy"), "{}", preset.message);
    let analysis = refused("version: 2\nreview:\n  analysis:\n    enabled: maybe\n");
    assert_eq!(analysis.field, "review.analysis.enabled");
}

#[test]
fn nothing_said_of_models_leaves_the_json_as_it_was() {
    let json = Config::default().to_json().to_string();
    assert!(!json.contains("model"), "{json}");
    assert!(!json.contains("analysis"), "{json}");
}

#[test]
fn release_checks_are_read_beside_the_items_and_never_share_a_name() {
    let text = "version: 1\nstages:\n  execution:\n    checks:\n      - name: unit\n        run: make test\n        report: cargo\n    release:\n      - name: e2e\n        run: make e2e\n        report: junit\n";
    let read = parse(text).expect("valid");
    let execution = &read.stages.execution;
    assert_eq!(execution.checks.len(), 1);
    assert_eq!(execution.release[0].name, "e2e");
    let names: Vec<&str> = execution
        .every_check()
        .map(|one| one.name.as_str())
        .collect();
    assert_eq!(names, ["unit", "e2e"]);
    // A release check is run only when asked for by name.
    let run = |named: Option<&[String]>| -> Vec<String> {
        execution
            .runnable(named)
            .into_iter()
            .map(|one| one.name)
            .collect()
    };
    assert_eq!(run(None), ["unit"]);
    assert_eq!(run(Some(&["e2e".to_owned()])), ["unit", "e2e"]);
    let rendered = crate::render::render(&read);
    assert!(
        rendered.contains("    release:\n      - name: e2e\n"),
        "{rendered}"
    );
    assert_eq!(
        parse(&rendered).expect("valid").stages.execution,
        *execution
    );
    let twice = refused(&text.replace("name: e2e", "name: unit"));
    assert_eq!(twice.field, "stages.execution.release.0.name");
}

#[test]
fn a_devflow_yaml_of_v0_2_1_reads_as_it_did() {
    let read = parse(
        "version: 1\nstages:\n  execution:\n    checks:\n      - name: unit\n        run: make test\n        report: cargo\n      - name: e2e\n        run: make e2e\n        report: junit\nreview:\n  consolidate: jev\ndecisions:\n  use: true\n  mode: enforce\n  rubrics:\n    briefing: devflow-brief\n    plan: devflow-plan\n",
    )
    .expect("valid");
    assert_eq!(read.review.consolidate, Consolidate::Jev);
    let names: Vec<&str> = read
        .stages
        .execution
        .checks
        .iter()
        .map(|one| one.name.as_str())
        .collect();
    assert_eq!(names, ["unit", "e2e"]);
    assert!(read.stages.execution.release.is_empty());
    assert_eq!(
        crate::jev::rubric_for(&read, "briefing").as_deref(),
        Some("devflow-brief")
    );
    assert_eq!(
        crate::jev::rubric_for(&read, "plan").as_deref(),
        Some("devflow-plan")
    );
    assert!(!crate::render::render(&read).contains("release:"));
}

#[test]
fn security_targets_are_read_written_back_and_held_to_what_a_target_is() {
    let read = parse(
        "version: 2\nsecurity:\n  targets:\n    - http://localhost:8080\n    - http://api:8000\n    - http://localhost:8080\n",
    )
    .expect("targets");
    assert_eq!(
        read.security.targets,
        ["http://localhost:8080", "http://api:8000"]
    );
    assert_eq!(parse(&crate::render::render(&read)).expect("again"), read);
    assert!(!crate::render::render(&Config::default()).contains("\nsecurity:"));
    assert!(Config::default().to_json().get("security").is_none());

    let wrong = refused("version: 2\nsecurity:\n  targets:\n    - http://localhost@evil.com\n");
    assert_eq!(
        (wrong.line, wrong.field.as_str()),
        (Some(4), "security.targets.0")
    );
    assert!(wrong.message.contains("`@`"), "{wrong}");
    assert_eq!(
        crate::config::unread("version: 2\nsecurity:\n  hosts: [x]\n")[0].field,
        "security.hosts"
    );
}

#[test]
fn criteria_headings_are_read_written_back_and_held_to_a_ceiling() {
    let text = "version: 2\ncriteria:\n  headings:\n    - Critérios de aceite\n    - \"Pronto quando:\"\n    - Critérios de aceite\n";
    let read = parse(text).expect("headings");
    assert_eq!(
        read.to_json()["criteria"]["headings"],
        serde_json::json!(["Critérios de aceite", "Pronto quando:"])
    );
    assert!(crate::config::unread(text).is_empty());
    assert_eq!(parse(&crate::render::render(&read)).expect("again"), read);

    let hashed = refused("version: 2\ncriteria:\n  headings:\n    - '## Critérios'\n");
    assert_eq!(
        (hashed.line, hashed.field.as_str()),
        (Some(4), "criteria.headings.0")
    );
    let most = crate::criteria::MOST_HEADINGS;
    let many: Vec<String> = (0..=most).map(|at| format!("h{at}")).collect();
    let many = refused(&format!(
        "version: 2\ncriteria:\n  headings: [{}]\n",
        many.join(", ")
    ));
    assert!(many.message.contains(&format!("at most {most}")), "{many}");
    let long = "x".repeat(crate::criteria::LONGEST_HEADING + 1);
    refused(&format!("version: 2\ncriteria:\n  headings: [{long}]\n"));
    assert_eq!(
        crate::config::unread("version: 2\ncriteria:\n  heading: [x]\n")[0].field,
        "criteria.heading"
    );
}

#[test]
fn a_file_without_criteria_headings_reads_and_writes_as_before() {
    let read = parse("version: 2\n").expect("bare");
    assert!(read.to_json().get("criteria").is_none());
    assert!(!crate::render::render(&read).contains("criteria:"));
    let empty = parse("version: 2\ncriteria:\n  headings: []\n").expect("empty");
    assert_eq!(empty, read);
}

#[test]
fn a_model_is_an_exact_tier_or_a_well_formed_id() {
    for good in [
        "small",
        "default",
        "large",
        "sonnet",
        "claude-opus-5-5",
        "gpt-5.1-codex",
        "openai/gpt-5:high",
        "claude-sonnet-4-5[1m]",
    ] {
        assert_eq!(crate::config::model_said(good), Ok(good), "{good}");
    }
    let tier = crate::config::model_said("Large").expect_err("a tier's case");
    assert!(tier.contains("`large`"), "{tier}");
    for bad in [
        "-x",
        "--dangerously-skip-permissions",
        "two words",
        "",
        "a;b",
        "x".repeat(101).as_str(),
    ] {
        let why = crate::config::model_said(bad).expect_err(bad);
        assert!(why.contains("small, default or large"), "{bad}: {why}");
    }
    let file = refused("version: 2\nstages:\n  - uses: builtin/plan\n    model: Large\n");
    assert_eq!(
        (file.line, file.field.as_str()),
        (Some(4), "stages.plan.model"),
        "{file}"
    );
    let reviewer = refused(
        "version: 2\nreview:\n  reviewers:\n    - { agent: claude, persona: devflow-all, model: \"-x\" }\n",
    );
    assert_eq!(reviewer.field, "review.reviewers.0.model", "{reviewer}");
}

/// Attackers run one after another unless `concurrency` says how many at
/// once, never more than may be declared.
#[test]
fn attackers_run_one_at_a_time_unless_concurrency_says() {
    let with = |at_once: &str| {
        format!("version: 1\nstages:\n  attack:\n    run: per-item\n    concurrency: {at_once}\n")
    };
    let plain = parse("version: 1\nstages:\n  attack:\n    run: per-item\n").expect("plain");
    assert_eq!(plain.stages.attack.concurrency, None);
    let two = parse(&with("2")).expect("two");
    assert_eq!(two.stages.attack.concurrency, Some(2));
    let written = crate::render::render(&two);
    assert_eq!(
        parse(&written).expect("written").stages.attack,
        two.stages.attack,
        "{written}"
    );
    for wrong in ["0", "5", "many", "-1"] {
        let why = refused(&with(wrong));
        assert!(
            why.to_string().contains("attackers at once"),
            "{wrong}: {why}"
        );
    }
}

/// The image goes into `docker run` before the command: one that reads as a
/// flag would set docker's own options, so only an image's name is read.
#[test]
fn an_attack_image_is_an_image_name_never_a_flag() {
    let with = |image: &str| {
        format!("version: 1\nstages:\n  attack: {{ run: sensitive, sandbox: docker, image: '{image}' }}\n")
    };
    for good in [
        "node:22",
        "ghcr.io/acme/tests:1.2-slim",
        "redis@sha256:abc123",
        "python:3.12_x",
    ] {
        let config = parse(&with(good)).unwrap_or_else(|why| panic!("{good}: {why}"));
        assert_eq!(config.stages.attack.image.as_deref(), Some(good));
    }
    for bad in ["--network=host", "-v/:/host", "node 22", "node;sh", "$(id)"] {
        let why = refused(&with(bad));
        assert_eq!(why.field, "stages.attack.image", "{bad}");
    }
    assert!(crate::sandbox::image_named("node:22"));
    assert!(!crate::sandbox::image_named("--privileged"));
}

/// `stages.attack.regression` takes each class devflow ships, the newest
/// among them, and refuses one it does not ship at its place, naming those
/// it does.
#[test]
fn a_regression_class_devflow_ships_is_read_and_any_other_refused() {
    let with = |classes: &str| {
        format!("version: 1\nstages:\n  attack:\n    run: per-item\n    regression: [{classes}]\n")
    };
    let config = parse(&with("xss, command-injection, ssti, open-redirect"))
        .unwrap_or_else(|why| panic!("{why}"));
    assert_eq!(
        config.stages.attack.regression,
        ["xss", "command-injection", "ssti", "open-redirect"]
    );
    let why = refused(&with("xss, csrf"));
    assert_eq!(why.field, "stages.attack.regression.1", "{why}");
    for name in crate::payloads::names() {
        assert!(why.to_string().contains(name), "{name}: {why}");
    }
}

/// An attacker's lens is one devflow names: any other word is refused at
/// its place, saying each one devflow names.
#[test]
fn an_attackers_lens_devflow_does_not_name_is_refused_saying_those_it_names() {
    let why = refused(
        "version: 1\nstages:\n  attack:\n    run: per-item\n    attackers:\n      - { agent: claude, lens: physical }\n",
    );
    assert_eq!(why.field, "stages.attack.attackers.0.lens", "{why}");
    for lens in Lens::ALL {
        assert!(why.to_string().contains(lens.word()), "{why}");
    }
}

/// A lens is kept on its attacker and written back as said, in the file
/// and in its JSON; the same agent and model through two lenses are two
/// attackers, and through one lens twice, one.
#[test]
fn an_attackers_lens_is_written_back_and_two_lenses_are_two_attackers() {
    let config = parse(
        "version: 2\nstages:\n  - uses: builtin/attack\n    run: per-item\n    attackers:\n      - { agent: claude, model: large, lens: access }\n      - { agent: claude, model: large, lens: injection }\n      - { agent: claude, model: large, lens: access }\n      - { agent: codex }\n",
    )
    .expect("read");
    let lenses: Vec<Option<Lens>> = config
        .stages
        .attack
        .attackers
        .iter()
        .map(|one| one.lens)
        .collect();
    assert_eq!(lenses, [Some(Lens::Access), Some(Lens::Injection), None]);
    let written = crate::render::render(&config);
    assert!(written.contains("        lens: access\n"), "{written}");
    assert_eq!(
        parse(&written).expect("written").stages.attack,
        config.stages.attack,
        "{written}"
    );
    let json = config.to_json();
    let step = json["stages"]
        .as_array()
        .and_then(|steps| steps.iter().find(|step| step["uses"] == "builtin/attack"))
        .expect("the attack's step");
    assert_eq!(step["attackers"][0]["lens"], "access", "{step}");
    assert_eq!(step["attackers"][1]["lens"], "injection", "{step}");
    assert!(step["attackers"][2].get("lens").is_none(), "{step}");
}

#[test]
fn coverage_and_the_roles_are_read_written_back_and_refused_when_wrong() {
    use super::Coverage;
    let config = parse(
        "version: 2\nreview: { coverage: off }\nstages:\n  attack: { run: sensitive, control: off, coverage: enforce }\nsecurity:\n  actors: [anon, member, anon]\n",
    )
    .expect("a config");
    assert_eq!(config.review.covers(), Coverage::Off);
    assert_eq!(config.stages.attack.covers(), Coverage::Enforce);
    assert_eq!(config.security.actors, ["anon", "member"]);
    let again = parse(&crate::render::render(&config)).expect("written back");
    assert_eq!(again, config);

    assert_eq!(Config::default().review.covers(), Coverage::Shadow);
    assert_eq!(Config::default().stages.attack.covers(), Coverage::Shadow);
    refused("version: 2\nreview: { coverage: on }\n");
    refused("version: 2\nsecurity: { actors: [a, b, c, d, e, f, g, h, i] }\n");
    refused("version: 2\nsecurity: { actors: ['Jo Doe'] }\n");
}

#[test]
fn the_second_check_is_off_unless_said_and_is_written_back() {
    use crate::config::SecondCheck;
    let read = |check: &str| {
        parse(&format!("version: 1\nreview:\n  check: {check}\n")).map(|config| config.review.check)
    };
    assert_eq!(Config::default().review.check, SecondCheck::Off);
    assert_eq!(read("off").expect("off"), SecondCheck::Off);
    assert!(read("maybe").is_err());
    let mut config = Config::default();
    config.review.check = SecondCheck::Council;
    let again = parse(&crate::render::render(&config)).expect("rendered");
    assert_eq!(again.review.check, SecondCheck::Council);
}

#[test]
fn the_notes_and_the_impact_are_off_unless_said_and_are_written_back() {
    let read = |said: &str| {
        parse(&format!("version: 1\nreview:\n  knowledge: {said}\n"))
            .map(|config| config.review.knowledge)
    };
    assert!(!Config::default().review.knowledge);
    assert_eq!(
        (read("on").ok(), read("off").ok()),
        (Some(true), Some(false))
    );
    assert!(read("maybe").is_err());
    let mut config = Config::default();
    (config.review.knowledge, config.review.impact) = (true, true);
    let again = parse(&crate::render::render(&config)).expect("rendered");
    assert!(again.review.knowledge && again.review.impact);
    assert!(!Config::default().review.impact);
}

#[test]
fn the_defender_is_off_unless_said_and_is_written_back() {
    use crate::config::Defender;
    let read = |said: &str| {
        parse(&format!(
            "version: 1\nstages:\n  attack:\n    run: per-item\n    defender: {said}\n"
        ))
        .map(|config| config.stages.attack.defender)
    };
    let on = |model: Option<&str>| {
        Some(Defender {
            enabled: true,
            model: model.map(str::to_owned),
        })
    };
    assert_eq!(Config::default().stages.attack.defender, None);
    assert_eq!(read("on").expect("on"), on(None));
    assert_eq!(read("{ model: large }").expect("map"), on(Some("large")));
    assert!(read("off").expect("off").is_some_and(|one| !one.enabled));
    assert!(read("maybe").is_err());
    for said in [on(None), on(Some("large"))] {
        let mut config = Config::default();
        config.stages.attack.run = AttackRun::PerItem;
        config.stages.attack.defender = said.clone();
        let again = parse(&crate::render::render(&config)).expect("rendered");
        assert_eq!(again.stages.attack.defender, said);
    }
}

/// Three rounds unless `rounds` says 1 to 10, kept when the file is written.
#[test]
fn an_item_has_three_rounds_unless_rounds_says() {
    let yaml = |rounds: &str| {
        format!("version: 1\nstages:\n  attack:\n    run: per-item\n    rounds: {rounds}\n")
    };
    let plain = parse("version: 1\nstages:\n  attack:\n    run: per-item\n").expect("reads");
    assert_eq!(plain.stages.attack.rounds, None);
    assert_eq!(plain.stages.attack.most_rounds(), 3);
    for (said, rounds) in [("1", 1), ("10", 10)] {
        let read = parse(&yaml(said)).expect("reads");
        assert_eq!(read.stages.attack.most_rounds(), rounds);
        let written = crate::render::render(&read);
        let back = parse(&written).expect("written");
        assert_eq!(back.stages.attack, read.stages.attack, "{written}");
    }
    for wrong in ["0", "11", "\"3\"", "none", "-1"] {
        assert!(parse(&yaml(wrong)).is_err(), "{wrong}");
    }
}
