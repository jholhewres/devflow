use super::*;
use crate::config::{Agent, Reviewer, Switch};

fn reviewer(persona: &str) -> Reviewer {
    Reviewer {
        agent: Agent::Claude,
        persona: persona.to_owned(),
        model: None,
    }
}

/// A project that holds on critical and high, read by spec and security,
/// attacked on a sensitive diff.
fn base() -> Config {
    let mut config = Config::default();
    config.review.block_on = vec![Severity::Critical, Severity::High];
    config.review.reviewers = vec![reviewer("devflow-spec"), reviewer("devflow-security")];
    config.review.verify = Verify::Advise;
    config.stages.attack.run = AttackRun::Sensitive;
    config
}

fn scale() -> Scale {
    Scale {
        small_lines: 50,
        sensitive: vec!["src/auth/**".to_owned()],
        sinks: true,
    }
}

fn said(base: &Config, head: &Config) -> Vec<String> {
    weakens(
        &Guarding::of(base, Texts::default()),
        &Guarding::of(head, Texts::default()),
    )
}

fn with_texts(before: Texts, after: Texts) -> Vec<String> {
    weakens(
        &Guarding::of(&base(), before),
        &Guarding::of(&base(), after),
    )
}

fn files(path: &str, text: &str) -> BTreeMap<String, String> {
    BTreeMap::from([(path.to_owned(), text.to_owned())])
}

#[test]
fn the_same_settings_weaken_nothing() {
    assert!(said(&base(), &base()).is_empty());
}

#[test]
fn a_severity_removed_from_block_on_weakens() {
    let mut head = base();
    head.review.block_on = vec![Severity::Critical];
    assert_eq!(
        said(&base(), &head),
        ["review.block_on no longer holds on high"]
    );
}

#[test]
fn a_severity_added_to_block_on_is_not_weakening() {
    let mut head = base();
    head.review.block_on.push(Severity::Medium);
    assert!(said(&base(), &head).is_empty());
}

#[test]
fn a_reviewer_removed_weakens() {
    let mut head = base();
    head.review.reviewers = vec![reviewer("devflow-spec")];
    assert_eq!(
        said(&base(), &head),
        ["review.reviewers: devflow-security has 0 of its 1 reader"]
    );
    // One of two readers of the same persona gone is one reader fewer.
    let mut twice = base();
    twice.review.reviewers.push(reviewer("devflow-security"));
    assert_eq!(
        said(&twice, &base()),
        ["review.reviewers: devflow-security has 1 of its 2 readers"]
    );
}

#[test]
fn adding_a_reviewer_is_not_weakening() {
    let mut head = base();
    head.review.reviewers.push(reviewer("devflow-standards"));
    assert!(said(&base(), &head).is_empty());
}

#[test]
fn scale_switched_on_weakens() {
    let mut head = base();
    head.review.scale = Some(scale());
    assert_eq!(said(&base(), &head), ["review.scale was switched on"]);
    // Switched off, every diff gets every reviewer again.
    assert!(said(&head, &base()).is_empty());
}

#[test]
fn a_larger_small_diff_weakens_and_a_smaller_one_does_not() {
    let mut before = base();
    before.review.scale = Some(scale());
    let mut larger = before.clone();
    larger.review.scale = Some(Scale {
        small_lines: 400,
        ..scale()
    });
    assert_eq!(
        said(&before, &larger),
        ["review.scale.small_lines went from 50 to 400"]
    );
    assert!(said(&larger, &before).is_empty());
}

#[test]
fn a_sensitive_path_or_the_sinks_dropped_from_scale_weakens() {
    let mut before = base();
    before.review.scale = Some(scale());
    let mut head = before.clone();
    head.review.scale = Some(Scale {
        sensitive: Vec::new(),
        sinks: false,
        ..scale()
    });
    assert_eq!(
        said(&before, &head),
        [
            "review.scale.sensitive lost `src/auth/**`",
            "review.scale.sinks was switched off"
        ]
    );
    let mut more = before.clone();
    more.review.scale = Some(Scale {
        sensitive: vec!["src/auth/**".to_owned(), "src/pay/**".to_owned()],
        ..scale()
    });
    assert!(said(&before, &more).is_empty());
}

#[test]
fn verify_lowered_weakens() {
    let mut head = base();
    head.review.verify = Verify::Off;
    assert_eq!(
        said(&base(), &head),
        ["review.verify went from advise to off"]
    );
    head.review.verify = Verify::Required;
    assert!(said(&base(), &head).is_empty());
}

#[test]
fn the_attack_asked_less_often_weakens() {
    // Least first: off, release, sensitive, per-item.
    let order = [
        AttackRun::Off,
        AttackRun::Release,
        AttackRun::Sensitive,
        AttackRun::PerItem,
    ];
    for (at, before) in order.iter().enumerate() {
        for (to, after) in order.iter().enumerate() {
            let (mut was, mut is) = (base(), base());
            was.stages.attack.run = *before;
            is.stages.attack.run = *after;
            assert_eq!(
                !said(&was, &is).is_empty(),
                to < at,
                "{} to {}",
                before.word(),
                after.word()
            );
        }
    }
    let mut head = base();
    head.stages.attack.run = AttackRun::Off;
    assert_eq!(
        said(&base(), &head),
        ["stages.attack.run went from sensitive to off"]
    );
}

#[test]
fn a_coverage_lowered_weakens() {
    use crate::config::Coverage;
    let mut head = base();
    head.review.coverage = Some(Coverage::Off);
    assert_eq!(
        said(&base(), &head),
        ["review.coverage went from shadow to off"]
    );
    head.review.coverage = Some(Coverage::Enforce);
    head.stages.attack.coverage = Some(Coverage::Shadow);
    assert!(said(&base(), &head).is_empty());
}

#[test]
fn feedback_bypass_or_control_switched_off_weakens() {
    let mut head = base();
    head.stages.attack.feedback = Some(Switch::Off);
    head.stages.attack.bypass = Some(Switch::Off);
    head.stages.attack.control = Some(crate::config::Control::Off);
    assert_eq!(
        said(&base(), &head),
        [
            "stages.attack.feedback was switched off",
            "stages.attack.bypass was switched off",
            "stages.attack.control was switched off"
        ]
    );
    // Said on where it was on by default, and switched back on: neither.
    let mut on = base();
    on.stages.attack.feedback = Some(Switch::On);
    assert!(said(&base(), &on).is_empty());
    assert!(said(&head, &base()).is_empty());
}

#[test]
fn a_line_removed_from_an_overlay_weakens() {
    let path = ".devflow/reviewers/devflow-security.overlay.md";
    let before = Texts {
        overlays: files(
            path,
            "Tokens are secrets.\nEvery route checks the tenant.\n",
        ),
        ..Texts::default()
    };
    let after = Texts {
        overlays: files(path, "Tokens are secrets.\n"),
        ..Texts::default()
    };
    assert_eq!(
        with_texts(before.clone(), after.clone()),
        [format!("{path} lost 1 line")]
    );
    // A line added, or moved, is no line gone.
    let added = Texts {
        overlays: files(
            path,
            "Every route checks the tenant.\n\nTokens are secrets.\nUploads are scanned.\n",
        ),
        ..Texts::default()
    };
    assert!(with_texts(before.clone(), added).is_empty());
    assert_eq!(
        with_texts(before, Texts::default()),
        [format!("{path} was removed")]
    );
    assert!(with_texts(Texts::default(), after).is_empty());
}

#[test]
fn a_line_removed_from_a_rubric_weakens() {
    let path = ".devflow/rubrics/devflow-finding.json";
    let before = Texts {
        rubrics: files(path, "{\n  \"a\": 1,\n  \"b\": 2\n}\n"),
        ..Texts::default()
    };
    let after = Texts {
        rubrics: files(path, "{\n  \"a\": 1,\n  \"b\": 1\n}\n"),
        ..Texts::default()
    };
    assert_eq!(with_texts(before, after), [format!("{path} lost 1 line")]);
}

const THREATS: &str = "# Threat model\n\n## Wanted\n- account takeover\n- tenant escape\n\n## Not wanted\n- self XSS\n\n## Validation\n- an exploit that fails before the fix\n\n## Notes\n- anything\n";

fn threats(text: &str) -> Texts {
    Texts {
        threat_model: Some((".devflow/threat-model.md".to_owned(), text.to_owned())),
        ..Texts::default()
    }
}

#[test]
fn a_line_removed_from_wanted_or_validation_weakens() {
    let head = THREATS
        .replace("- tenant escape\n", "")
        .replace("- an exploit that fails before the fix\n", "");
    assert_eq!(
        with_texts(threats(THREATS), threats(&head)),
        [
            ".devflow/threat-model.md: `Wanted` lost 1 line",
            ".devflow/threat-model.md: `Validation` lost 1 line"
        ]
    );
    // The file gone is every owned line gone.
    assert_eq!(
        with_texts(threats(THREATS), Texts::default()).len(),
        2,
        "the model removed"
    );
}

#[test]
fn a_line_added_to_not_wanted_weakens() {
    let head = THREATS.replace("- self XSS\n", "- self XSS\n- account takeover\n");
    assert_eq!(
        with_texts(threats(THREATS), threats(&head)),
        [".devflow/threat-model.md: `Not wanted` gained 1 line"]
    );
    // One taken out of it widens what is hunted.
    let fewer = THREATS.replace("- self XSS\n", "");
    assert!(with_texts(threats(THREATS), threats(&fewer)).is_empty());
}

#[test]
fn adding_to_wanted_is_not_weakening() {
    let head = THREATS.replace("- tenant escape\n", "- tenant escape\n- SSRF to metadata\n");
    assert!(with_texts(threats(THREATS), threats(&head)).is_empty());
}

#[test]
fn a_line_changed_outside_the_owned_sections_is_not_weakening() {
    let head = THREATS.replace("- anything\n", "");
    assert!(with_texts(threats(THREATS), threats(&head)).is_empty());
    // A model with no owned section is free text: nothing in it is guarded.
    assert!(with_texts(threats("Mind the tokens.\n"), threats("")).is_empty());
}

#[test]
fn the_digest_follows_every_guarding_setting_and_file() {
    let same = Guarding::of(&base(), Texts::default()).digest();
    assert_eq!(same, Guarding::of(&base(), Texts::default()).digest());
    let mut head = base();
    head.review.block_on = vec![Severity::Critical];
    assert_ne!(same, Guarding::of(&head, Texts::default()).digest());
    assert_ne!(same, Guarding::of(&base(), threats(THREATS)).digest());
    // What guards nothing does not move it.
    let mut other = base();
    other.stages.attack.test = Some("npm test".to_owned());
    assert_eq!(same, Guarding::of(&other, Texts::default()).digest());
}

#[test]
fn a_loosening_change_is_held_to_what_its_base_says() {
    let overlay = ".devflow/reviewers/devflow-spec.overlay.md";
    let kept = ".devflow/reviewers/devflow-security.overlay.md";
    let mut before = Texts {
        overlays: files(overlay, "Titles are shown to customers.\n"),
        ..threats(THREATS)
    };
    before
        .overlays
        .insert(kept.to_owned(), "Tokens.\n".to_owned());
    let mut after = Texts {
        overlays: files(kept, "Tokens.\nUploads.\n"),
        ..threats(&THREATS.replace("- tenant escape\n", ""))
    };
    after.rubrics = files(".devflow/rubrics/new.json", "{}");
    let mut head = base();
    head.review.block_on = vec![Severity::Critical];
    head.review.reviewers.clear();
    head.stages.attack.run = AttackRun::Off;
    head.stages.attack.test = Some("npm test".to_owned());
    let held = held_to(&head, &base(), &before, &after);
    assert_eq!(held.review.block_on, base().review.block_on);
    assert_eq!(held.review.reviewers, base().review.reviewers);
    assert_eq!(held.stages.attack.run, AttackRun::Sensitive);
    // What guards nothing stays as the change has it.
    assert_eq!(held.stages.attack.test.as_deref(), Some("npm test"));
    // Only the files the change loosened are read at BASE.
    assert_eq!(
        held.at_base.keys().map(String::as_str).collect::<Vec<_>>(),
        [overlay, ".devflow/threat-model.md"]
    );
    assert_eq!(held.at_base[overlay], "Titles are shown to customers.\n");
}

#[test]
fn only_the_projects_own_guarding_files_are_read_at_a_commit_and_in_the_checkout() {
    let dir = tempfile::tempdir().expect("dir");
    let root = dir.path();
    crate::git::fixture::repo(root);
    let write = |path: &str, text: &str| {
        let at = root.join(path);
        std::fs::create_dir_all(at.parent().expect("parent")).expect("folder");
        std::fs::write(at, text).expect("write");
    };
    write(".devflow/devflow.yaml", "version: 2\n");
    write(".devflow/reviewers/devflow-spec.overlay.md", "One.\nTwo.\n");
    write(".devflow/reviewers/notes.md", "not an overlay\n");
    write(
        ".devflow/reviewers/deep/x.overlay.md",
        "not directly in it\n",
    );
    write(".devflow/rubrics/devflow-plan.json", "{}\n");
    write(".devflow/threat-model.md", THREATS);
    crate::git::fixture::commit(root, "guarding files");
    let base = crate::git::commit_of(root, "HEAD").expect("head");
    write(".devflow/reviewers/devflow-spec.overlay.md", "One.\n");
    std::fs::remove_file(root.join(".devflow/threat-model.md")).expect("remove");

    let before = at(root, &base).expect("at base");
    assert_eq!(
        before.overlays.keys().collect::<Vec<_>>(),
        [".devflow/reviewers/devflow-spec.overlay.md"]
    );
    assert_eq!(
        before.rubrics.keys().collect::<Vec<_>>(),
        [".devflow/rubrics/devflow-plan.json"]
    );
    assert_eq!(
        before.threat_model.as_ref().map(|(_, text)| text.as_str()),
        Some(THREATS)
    );
    let now = here(root);
    assert_eq!(
        now.overlays[".devflow/reviewers/devflow-spec.overlay.md"],
        "One.\n"
    );
    assert_eq!(now.threat_model, None);
    assert_eq!((before.left_out, now.left_out), (0, 0));
    assert_eq!(
        weakens(
            &Guarding::of(&base_config(), before),
            &Guarding::of(&base_config(), now)
        )
        .len(),
        3
    );
}

fn base_config() -> Config {
    base()
}

#[test]
fn a_guarding_file_past_the_cap_is_left_out_and_counted() {
    let dir = tempfile::tempdir().expect("dir");
    let root = dir.path();
    let folder = root.join(".devflow/reviewers");
    std::fs::create_dir_all(&folder).expect("folder");
    std::fs::write(root.join(".devflow/devflow.yaml"), "version: 2\n").expect("yaml");
    std::fs::write(
        folder.join("big.overlay.md"),
        "x".repeat(MOST_BYTES as usize + 1),
    )
    .expect("big");
    for at in 0..MOST_FILES + 2 {
        std::fs::write(folder.join(format!("p{at:03}.overlay.md")), "line\n").expect("overlay");
    }
    let read = here(root);
    assert_eq!(read.overlays.len(), MOST_FILES);
    assert_eq!(read.left_out, 3);
}

#[test]
fn switching_the_second_check_on_weakens_and_off_does_not() {
    use crate::config::SecondCheck;
    let (off, mut on) = (base_config(), base_config());
    on.review.check = SecondCheck::Council;
    let of = |config: &Config| Guarding::of(config, Texts::default());
    assert_eq!(
        weakens(&of(&off), &of(&on)),
        ["review.check was switched on"]
    );
    assert!(weakens(&of(&on), &of(&off)).is_empty());
    let held = held_to(&on, &off, &Texts::default(), &Texts::default());
    assert_eq!(held.review.check, SecondCheck::Off);
}

#[test]
fn an_overlay_rewritten_with_the_same_coverage_does_not_weaken() {
    let before = "# Ours\n\nTokens are secrets.\nEvery route under `src/api/` checks the tenant first.\n\n- uploads go through `scan_file`\n";
    let clearer = "# This project\n\n- Tokens are secrets: treat them so.\n- Every route under `src/api/` checks its tenant first.\n- Uploads always go through `scan_file`.\n";
    assert_eq!(overlay_lost(before, clearer), 0);
    for (what, after) in [
        ("a path gone", clearer.replace("`src/api/`", "the API")),
        (
            "a rule gone",
            clearer.replace("- Tokens are secrets: treat them so.\n", ""),
        ),
        (
            "an exception",
            clearer.replace("tenant first", "tenant unless internal"),
        ),
        ("a negation", clearer.replace("Every route", "No route")),
        (
            "another rule",
            clearer.replace("Tokens are secrets: treat them so", "Be kind to customers"),
        ),
    ] {
        assert!(overlay_lost(before, &after) > 0, "{what}: {after}");
    }
    let path = ".devflow/reviewers/devflow-security.overlay.md";
    let of = |text: &str| Texts {
        overlays: files(path, text),
        ..Texts::default()
    };
    assert!(with_texts(of(before), of(clearer)).is_empty());
    let held = held_to(&base(), &base(), &of(before), &of(clearer));
    assert!(held.at_base.is_empty());
}

#[test]
fn switching_the_notes_off_weakens_and_on_does_not() {
    let (off, mut on) = (base_config(), base_config());
    on.review.knowledge = true;
    let of = |config: &Config| Guarding::of(config, Texts::default());
    assert_eq!(
        weakens(&of(&on), &of(&off)),
        ["review.knowledge was switched off"]
    );
    assert!(weakens(&of(&off), &of(&on)).is_empty());
    assert!(
        held_to(&off, &on, &Texts::default(), &Texts::default())
            .review
            .knowledge
    );
}

#[test]
fn what_decides_a_proof_changed_weakens_and_set_first_does_not() {
    let of = |test: Option<&str>, image: Option<&str>| {
        let mut config = base();
        config.stages.attack.test = test.map(str::to_owned);
        config.stages.attack.image = image.map(str::to_owned);
        config
    };
    let before = of(
        Some("sh scripts/run.sh \"$DEVFLOW_EXPLOIT\""),
        Some("node:22"),
    );
    assert!(said(&of(None, None), &before).is_empty());
    assert!(said(&before, &before).is_empty());
    assert!(said(&before, &of(Some("true"), Some("node:22")))[0].contains("stages.attack.test"));
    assert_eq!(
        said(&before, &of(None, None)),
        ["stages.attack.test was taken out"]
    );
    let image = of(before.stages.attack.test.as_deref(), Some("mine:1"));
    assert!(said(&before, &image)[0].contains("stages.attack.image"));
    let mut off = before.clone();
    off.stages.attack.sandbox = Some(crate::config::SandboxChoice::Off);
    assert!(said(&before, &off)[0].contains("stages.attack.sandbox"));
    let held = held_to(&image, &before, &Texts::default(), &Texts::default());
    assert_eq!(held.stages.attack.image, before.stages.attack.image);
    assert_eq!(named_by_test(&before), ["scripts/run.sh", "sh"]);
    let with = |text: &str| {
        let mut guarding = Guarding::of(&before, Texts::default());
        guarding.runner = files("scripts/run.sh", text);
        guarding
    };
    assert!(weakens(&with("a"), &with("b"))[0].contains("scripts/run.sh"));
    // A confirmation given while none of it had changed still stands.
    assert_eq!(with("a").digest_since(&with("a")), of_digest(&base()));
    assert_ne!(with("b").digest_since(&with("a")), of_digest(&base()));
}

fn of_digest(config: &Config) -> String {
    Guarding::of(config, Texts::default()).digest()
}

#[test]
fn more_rounds_before_the_person_decides_weakens_and_the_default_changes_no_digest() {
    let of = |rounds: Option<u8>| {
        let mut config = base();
        config.stages.attack.rounds = rounds;
        config
    };
    assert_eq!(
        said(&base(), &of(Some(9))),
        ["stages.attack.rounds went from 3 to 9"]
    );
    assert!(said(&base(), &of(Some(1))).is_empty());
    assert!(said(&base(), &of(Some(3))).is_empty());
    let digest = |config: &Config| Guarding::of(config, Texts::default()).digest();
    assert_eq!(digest(&base()), digest(&of(Some(3))));
    assert_ne!(digest(&base()), digest(&of(Some(9))));
}
