//! At `prove`, an exploit green at HEAD shows the hole shut only when its
//! control passes there too: a path that no longer works stops every input,
//! the attacker's and the owner's. Run where this machine has a sandbox.

use devflow_engine::paths::Real as _;
use serde_json::{json, Value};
use std::path::Path;
use std::time::{Duration, SystemTime};

const CODE: &str = "src/session.txt";
/// Red where any key is accepted; its control, red where none is.
const EXPLOIT: &str = "if [ \"$DEVFLOW_EXPLOIT_TEST\" = owner ]; then grep -q accept src/session.txt; exit $?; fi\nif grep -q any src/session.txt; then echo 'devflow-hole h1: forged'; exit 1; fi\nexit 0\n";

fn git(repo: &Path, args: &[&str]) -> String {
    let done = std::process::Command::new("git")
        .args(args)
        .current_dir(repo)
        .output()
        .expect("git");
    assert!(done.status.success(), "git {args:?}");
    String::from_utf8_lossy(&done.stdout).trim().to_owned()
}

/// The hole's proof once the code reads `fix`.
fn proof(fix: &str, yaml: &str) -> Value {
    let dir = tempfile::tempdir().expect("dir");
    let root = dir.path().real().expect("root");
    let checkout = root.join("checkout");
    std::fs::create_dir_all(checkout.join("src")).expect("checkout");
    git(&checkout, &["init", "-q"]);
    git(&checkout, &["config", "user.email", "test@example.invalid"]);
    git(&checkout, &["config", "user.name", "Test"]);
    git(&checkout, &["config", "commit.gpgsign", "false"]);
    std::fs::write(checkout.join(CODE), "accept any key\n").expect("hole");
    git(&checkout, &["add", "-A"]);
    git(&checkout, &["commit", "-q", "-m", "hole"]);
    let holed = git(&checkout, &["rev-parse", "HEAD"]);
    std::fs::write(checkout.join(CODE), fix).expect("fix");
    git(&checkout, &["commit", "-q", "-am", "fix"]);
    let fixed = git(&checkout, &["rev-parse", "HEAD"]);
    let folder = root.join("home/card_1/20261204T110000Z");
    std::fs::create_dir_all(folder.join("exploits/h1")).expect("run");
    std::fs::write(folder.join("exploits/h1/forged.sh"), EXPLOIT).expect("exploit");
    let report = json!({ "version": 1, "item": "card_1", "run": "20261204T110000Z", "head": holed,
        "mode": "item", "attackers": [{ "agent": "claude", "model": "large", "turns": 1, "duration_ms": 10 }],
        "hypotheses": [{
            "id": "h1", "title": "a forged cookie is accepted", "class": "authn", "file": CODE,
            "line": 1, "severity": "high", "status": "confirmed", "reason": "no key is checked",
            "from": "attack", "verified": { "by": "sandbox", "result": "confirmed", "evidence": "red" },
            "exploit": { "path": "tests/forged.sh", "test": "forged", "saved": "exploits/h1/forged.sh",
                "fails_with": "devflow-hole h1: forged", "control": { "test": "owner" } } }] });
    std::fs::write(
        folder.join(devflow_engine::attack::REPORT),
        report.to_string(),
    )
    .expect("report");
    let config = devflow_engine::config::parse(yaml).expect("yaml");
    let report = devflow_engine::attack::prove(&devflow_engine::attack::Proving {
        root: &checkout,
        folder: &folder,
        config: &config,
        head: &fixed,
        scratch: &root.join("trees"),
        at: SystemTime::UNIX_EPOCH + Duration::from_secs(1_796_400_000),
        stack: None,
    })
    .expect("proved");
    report["hypotheses"][0]["proof"].clone()
}

#[test]
fn a_fix_is_proven_only_with_its_control_green_too() {
    let Some(sandbox) = devflow_engine::sandbox::for_test() else {
        return;
    };
    let yaml = format!(
        "version: 1\nstages:\n  attack: {{ run: sensitive, test: 'sh \"$DEVFLOW_EXPLOIT\"', image: '{}' }}\n",
        sandbox.image.unwrap_or_default()
    );
    let fixed = proof("accept the owner's key\n", &yaml);
    assert_eq!(fixed["base"]["result"], "red", "{fixed:#}");
    assert_eq!(fixed["head"]["result"], "green", "{fixed:#}");
    let broken = proof("refuse all\n", &yaml);
    assert_eq!(broken["head"]["result"], "error", "{broken:#}");
    let why = broken["head"]["reason"].as_str().expect("why");
    assert!(why.contains("its control `owner` did not pass"), "{why}");
    // With no control asked, green alone is a proof, as before.
    let off = yaml.replace("run: sensitive", "run: sensitive, control: off");
    assert_eq!(proof("refuse all\n", &off)["head"]["result"], "green");
}
