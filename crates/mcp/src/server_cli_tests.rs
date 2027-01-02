use super::*;
use crate::consent::How;

/// Each reply of the stand-in for ssh, by what docker is asked there.
fn ssh(dir: &Path, rootless: bool, image_there: bool) -> std::ffi::OsString {
    let security = if rootless {
        "[\"name=rootless\"]"
    } else {
        "[]"
    };
    let image = if image_there {
        "echo linux"
    } else {
        "echo 'Error: No such image: x' >&2; exit 1"
    };
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let at = bin.join("ssh");
    std::fs::write(
        &at,
        format!(
            "#!/bin/sh\necho \"$*\" >> '{0}/asked'\ncase \"$*\" in\n\
             *\"'info'\"*) echo '{{\"ServerVersion\":\"29.0.0\",\"OSType\":\"linux\",\"Architecture\":\"x86_64\",\"MemoryLimit\":true,\"PidsLimit\":true,\"CpuCfsQuota\":true,\"SecurityOptions\":{security}}}' ;;\n\
             *\"'inspect'\"*) {image} ;;\n*) exit 0 ;;\nesac\n",
            dir.display()
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    bin.into_os_string()
}

fn project(dir: &Path) -> std::path::PathBuf {
    let root = dir.join("checkout");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(
        root.join("package.json"),
        "{ \"devDependencies\": { \"jest\": \"29\" } }",
    )
    .unwrap();
    root
}

/// The person's server is kept on their machine on a yes, pulled to only on
/// another, and `local` forgets it; a no keeps nothing.
#[test]
#[cfg(unix)]
fn a_server_is_kept_on_the_persons_yes_and_pulled_to_on_another() {
    let dir = tempfile::tempdir().unwrap();
    let root = project(dir.path());
    let consent = Consent::at(&dir.path().join("config"));
    let path = ssh(dir.path(), true, false);
    let asked = || std::fs::read_to_string(dir.path().join("asked")).unwrap_or_default();
    let answer = |all: &[bool], name: &str| {
        let left = std::cell::RefCell::new(all.to_vec());
        let confirm = |_: &str| Ok(left.borrow_mut().remove(0));
        choose(&root, name, &consent, &path, Yes::Person, &confirm).unwrap();
        assert!(left.borrow().is_empty());
    };
    answer(&[false], "ssh://lab");
    assert_eq!(consent.server(&root), None);
    answer(&[true, false], "ssh://lab");
    assert_eq!(consent.server(&root).unwrap().name, "ssh://lab");
    assert!(!asked().contains("'pull'"));
    answer(&[true, true], "ssh://lab");
    assert!(
        asked().contains("'pull' '--quiet' 'node:22'"),
        "{}",
        asked()
    );
    answer(&[true], "local");
    assert_eq!(consent.server(&root), None);
    let given = consent.given(&root);
    let whats: Vec<&str> = given.iter().map(|one| one.what.as_str()).collect();
    assert_eq!(
        whats.last(),
        Some(&"the attack's exploits run on this machine")
    );
    // Nothing of it is written in the repository.
    let files: Vec<_> = std::fs::read_dir(&root).unwrap().flatten().collect();
    assert_eq!(files.len(), 1, "{files:?}");
}

/// A docker that is not rootless is said before the yes, and so is what goes
/// there and what stays.
#[test]
#[cfg(unix)]
fn what_goes_there_is_said_before_the_yes() {
    let dir = tempfile::tempdir().unwrap();
    let root = project(dir.path());
    for rootless in [true, false] {
        let path = ssh(dir.path(), rootless, true);
        let server = Server::named("ssh://lab", None).unwrap();
        let reached = Reached::to(&server, &path).unwrap();
        let said = shown(&Project::at(&root), &reached, "node:22", true).join("\n");
        assert_eq!(said.contains("CAREFUL"), !rootless, "{said}");
        for part in [
            "the code as committed",
            "the installed dependencies",
            "a secret written in the code goes with it",
            "never here instead",
        ] {
            assert!(said.contains(part), "{part}: {said}");
        }
    }
}

/// An agent's yes is kept as one, in a file an older devflow still reads.
#[test]
fn an_agents_choice_is_kept_as_its_own_in_a_file_an_older_devflow_reads() {
    let dir = tempfile::tempdir().unwrap();
    let root = project(dir.path());
    let consent = Consent::at(dir.path());
    let server = Server::named("ssh://lab", None).unwrap();
    consent
        .choose_server(&root, Some(&server), How::Agent, SystemTime::now())
        .unwrap();
    assert_eq!(consent.given(&root)[0].how, How::Agent);
    let text = std::fs::read_to_string(dir.path().join("consent.json")).unwrap();
    let kept: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(kept["given"][0]["how"], "terminal");
    assert_eq!(kept["given"][0]["by"], "agent");
}
