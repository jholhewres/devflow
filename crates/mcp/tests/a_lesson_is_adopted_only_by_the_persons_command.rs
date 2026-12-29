//! `devflow lessons adopt` adds a lesson to an overlay only after the
//! person's yes on a terminal; once adopted it is told no more.

use std::path::Path;
use std::process::{Command, Output, Stdio};

use devflow_engine::lessons;

fn devflow(root: &Path, cache: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_devflow"))
        .arg("--root")
        .arg(root)
        .args(args)
        .env("HOME", cache)
        .env("USERPROFILE", cache)
        .env("XDG_CONFIG_HOME", cache.join("config"))
        .env("XDG_CACHE_HOME", cache)
        .env("DEVFLOW_NO_UPDATE", "1")
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

/// The one folder in `at`.
fn only(at: &Path) -> std::path::PathBuf {
    std::fs::read_dir(at)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path()
}

#[test]
fn a_lesson_is_adopted_only_by_the_persons_command() {
    let dir = tempfile::tempdir().unwrap();
    let (root, cache) = (dir.path().join("repo"), dir.path().join("cache"));
    std::fs::create_dir_all(&root).unwrap();
    let made = Command::new("git").args(["init", "-q"]).arg(&root).status();
    assert!(made.unwrap().success());
    let none = devflow(&root, &cache, &["lessons", "list"]);
    assert!(String::from_utf8_lossy(&none.stdout).contains("No lesson yet"));

    // The command made the project's home in the cache: the ledger goes there.
    let project = only(&cache.join("devflow/projects"));
    let home = devflow_engine::lineage::home(&project, &root).unwrap();
    let report = serde_json::json!({ "hypotheses": [{ "id": "h1", "class": "authz",
        "file": "src/orders.rs", "status": "confirmed", "verified": { "by": "sandbox" } }] });
    lessons::attack_taught(&home, "1", "20261201T000000Z", &report).unwrap();
    let id = lessons::read(&home)[0].id.clone();
    let listed = devflow(&root, &cache, &["lessons", "list"]);
    assert!(String::from_utf8_lossy(&listed.stdout).contains(&id));

    let refused = devflow(&root, &cache, &["lessons", "adopt", &id]);
    assert!(!refused.status.success());
    let (out, err) = (
        String::from_utf8_lossy(&refused.stdout),
        String::from_utf8_lossy(&refused.stderr),
    );
    assert!(err.contains("on a terminal"), "{err}");
    assert!(out.contains("attack/1/20261201T000000Z/h1"), "{out}");
    assert!(out.contains("No bench comparison was kept"), "{out}");
    let overlay = root.join(".devflow/reviewers/devflow-security.overlay.md");
    assert!(!overlay.exists() && !lessons::read(&home)[0].adopted);

    // What a yes does: the overlay keeps what it said, and says the lesson.
    std::fs::create_dir_all(overlay.parent().unwrap()).unwrap();
    std::fs::write(&overlay, "- Orders have an owner.\n").unwrap();
    lessons::adopt(&root, &home, &id).unwrap();
    let said = std::fs::read_to_string(&overlay).unwrap();
    assert!(
        said.starts_with("- Orders have an owner.\n- An exploit confirmed"),
        "{said}"
    );
    let kept = lessons::read(&home);
    assert!(lessons::recalled(&kept, &["src/orders.rs".to_owned()]).is_empty());
    assert!(lessons::adopt(&root, &home, &id).is_err());
}
