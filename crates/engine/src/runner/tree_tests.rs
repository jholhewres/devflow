use super::*;

/// A grandchild whose parent already ended is under no process of the tree
/// any more, and is ended with it all the same.
#[test]
fn a_grandchild_whose_parent_is_gone_ends_with_the_run() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (began, outlived) = (dir.path().join("began"), dir.path().join("outlived"));
    let script = format!(
        "sh -c '(echo > \"{}\"; sleep 3; echo > \"{}\") &'; sleep 30",
        crate::paths::slashed(&began),
        crate::paths::slashed(&outlived)
    );
    let mut command = crate::env::shell(&script).expect("sh");
    command.stdin(std::process::Stdio::null());
    let mut tree = started(&mut command).expect("started");
    let waited = Instant::now();
    while !began.exists() && waited.elapsed() < Duration::from_secs(20) {
        std::thread::sleep(LOOK);
    }
    assert!(began.exists(), "the grandchild never ran");
    tree.end();
    assert!(tree.child.try_wait().expect("looked").is_some());
    std::thread::sleep(Duration::from_secs(4));
    assert!(!outlived.exists(), "the grandchild outlived the run");
}
