//! A patch that names a path out of the repository, git's own folder, a
//! link or nothing at all is refused before anything is written.

use devflow_engine::defense::files_of;

fn patch(from: &str, to: &str) -> String {
    format!("--- {from}\n+++ {to}\n@@ -1 +1 @@\n-a\n+b\n")
}

#[test]
fn the_defense_patch_touches_only_files_in_the_repository() {
    assert_eq!(
        files_of(&patch("a/src/x.js", "b/src/x.js")),
        Ok(vec!["src/x.js".to_owned()])
    );
    assert_eq!(
        files_of(&patch("/dev/null", "b/new.js")),
        Ok(vec!["new.js".to_owned()])
    );
    // A removed line that looks like a header is code.
    let code = "--- a/q.sql\n+++ b/q.sql\n@@ -1,2 +1 @@\n--- /etc/passwd\n a\n";
    assert_eq!(files_of(code), Ok(vec!["q.sql".to_owned()]));
    for wrong in [
        patch("a/../out.js", "b/../out.js"),
        patch("a/x", "/etc/passwd"),
        patch("a/.git/hooks/pre-commit", "b/.git/hooks/pre-commit"),
        patch("a/sub/.GIT/config", "b/sub/.GIT/config"),
        patch("a/x", "b/a//x"),
        "diff --git a/l b/l\nnew file mode 120000\n--- /dev/null\n+++ b/l\n@@ -0,0 +1 @@\n+/etc\n"
            .to_owned(),
        "diff --git a/x b/x\nrename from x\nrename to ../y\n".to_owned(),
        "diff --git a/x b/x\nGIT binary patch\n".to_owned(),
        "Change the check so it verifies.".to_owned(),
        String::new(),
    ] {
        assert!(files_of(&wrong).is_err(), "{wrong}");
    }
}
