use std::net::IpAddr;

use devflow_engine::config::parse;
use devflow_engine::{proposal, State};
use serde_json::json;

use super::*;

const YAML: &str = "version: 2\nenabled: true\nstages:\n  execution:\n    checks:\n      - name: unit\n        run: sh check.sh\n  attack:\n    run: per-item\n    test: sh run.sh \"$DEVFLOW_EXPLOIT\"\nreview:\n  block_on: [critical, high]\n";

/// What setting `path` to `value` over [`YAML`] loosens.
fn set(path: &str, value: Value) -> Vec<String> {
    let before = parse(YAML).expect("reads");
    let state = State::Valid(YAML.to_owned(), Box::new(before.clone()));
    let changes = [(path.to_owned(), value)];
    let made = proposal::set_all_in(&Default::default(), &state, &changes, true)
        .unwrap_or_else(|why| panic!("{path}: {why}"));
    assert_ne!(made.config, before, "{path} changes something");
    loosened(&before, &made.config)
}

#[test]
fn a_change_that_takes_from_a_gate_is_past_an_agents_yes() {
    for (path, value) in [
        ("enabled", json!(false)),
        ("review.block_on", json!(["critical"])),
        ("review.coverage", json!("off")),
        ("stages.review.enabled", json!(false)),
        ("stages.plan.approve", json!("none")),
        ("stages.plan.unblock_on", json!("gate")),
        ("stages.completion.gate", json!("another")),
        ("stages.execution.checks", json!([])),
        (
            "stages.execution.checks",
            json!([{ "name": "unit", "run": "true" }]),
        ),
        ("stages.attack.run", json!("off")),
        ("stages.attack.rounds", json!(9)),
        ("stages.attack.test", json!("true")),
        ("stages.attack.sandbox", json!("off")),
        ("decisions.mode", json!("enforce")),
        ("decisions", json!({ "use": true, "mode": "enforce" })),
        ("security.stack", json!("compose.yaml")),
        (
            "security",
            json!({ "targets": ["http://127.0.0.1:80"], "stack": "compose.yaml" }),
        ),
    ] {
        assert!(!set(path, value.clone()).is_empty(), "{path}: {value}");
    }
}

#[test]
fn a_change_that_only_adds_or_guards_nothing_is_within_it() {
    for (path, value) in [
        ("review.block_on", json!(["critical", "high", "medium"])),
        ("review.coverage", json!("enforce")),
        ("stages.plan.model", json!("large")),
        ("stages.attack.image", json!("node:22")),
        ("stages.attack.sandbox", json!("bwrap")),
        (
            "stages.execution.checks",
            json!([{ "name": "unit", "run": "sh check.sh" }, { "name": "lint", "run": "sh lint.sh" }]),
        ),
        ("criteria.headings", json!(["Done when"])),
        ("security.targets", json!(["http://127.0.0.1:80"])),
        ("security.actors", json!(["member"])),
    ] {
        assert_eq!(set(path, value), [""; 0], "{path}");
    }
}

#[test]
fn a_target_is_loopback_only_by_every_address_it_leads_to() {
    let ip = |text: &str| -> IpAddr { text.parse().expect("ip") };
    let found = Pins::from([
        (
            "http://localhost:80".to_owned(),
            vec![ip("127.0.0.1"), ip("::1")],
        ),
        ("http://api:80".to_owned(), vec![ip("172.18.0.3")]),
        (
            "http://both:80".to_owned(),
            vec![ip("127.0.0.1"), ip("10.0.0.2")],
        ),
    ]);
    for (url, is) in [
        ("http://127.0.0.1:8080", true),
        ("http://[::1]:8080", true),
        ("http://localhost", true),
        ("http://api", false),
        ("http://both", false),
        ("http://unresolved", false),
        ("https://shop.example.com", false),
    ] {
        assert_eq!(loopback(url, &found), is, "{url}");
    }
}
