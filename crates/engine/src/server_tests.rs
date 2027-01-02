use super::*;

/// A server is named by plain words alone: nothing ssh or docker would read
/// as a flag, and nothing of a shell's.
#[test]
fn a_server_is_named_by_plain_words_alone() {
    for fine in ["ssh://lab", "ssh://me@lab.test", "ssh://me@lab-2.test:2222"] {
        let server = Server::named(fine, None).expect(fine);
        assert_eq!(
            (server.name.as_str(), server.endpoint.as_str()),
            (fine, fine)
        );
    }
    for refused in [
        "ssh://",
        "ssh://-oProxyCommand=true",
        "ssh://me@-lab",
        "ssh://-me@lab",
        "ssh://lab;id",
        "ssh://lab/path",
        "ssh://lab:0",
        "ssh://lab:x",
        "ssh://me@you@lab",
        "ssh://lab lab",
        "tcp://lab.test:2375",
        "-c",
        "a context",
        "",
    ] {
        assert!(Server::named(refused, None).is_err(), "{refused}");
    }
}

#[test]
fn a_docker_on_this_machine_is_not_elsewhere() {
    for here in [
        "unix:///var/run/docker.sock",
        "unix:///home/u/.colima/default/docker.sock",
        "npipe:////./pipe/docker_engine",
        "tcp://127.0.0.1:2375",
        "tcp://localhost:2375",
        "tcp://[::1]:2375",
        "/var/run/docker.sock",
        "",
    ] {
        assert!(!elsewhere(here), "{here}");
    }
    for there in [
        "ssh://lab",
        "tcp://192.0.2.1:2376",
        "https://lab.test:2376",
        "tcp://localhost.lab.test:2376",
        "tcp://127.0.0.1@lab.test:2376",
    ] {
        assert!(elsewhere(there), "{there}");
    }
}

/// A context is asked of docker: one on this machine, or reached in the
/// clear, is refused.
#[test]
#[cfg(unix)]
fn a_context_is_another_machine_reached_with_tls_or_ssh() {
    let dir = tempfile::tempdir().expect("dir");
    let said = |host: &str, tls: &str, skip: bool| {
        let docker = dir.path().join("docker");
        crate::agents::tests::written_apart(
            &docker,
            &format!("#!/bin/sh\necho '[{{\"Name\":\"lab\",\"Endpoints\":{{\"docker\":{{\"Host\":\"{host}\",\"SkipTLSVerify\":{skip}}}}},\"TLSMaterial\":{tls}}}]'\n"),
        );
        Server::named("lab", Some(&docker))
    };
    let kept = "{\"docker\":[\"ca.pem\",\"cert.pem\",\"key.pem\"]}";
    assert_eq!(
        said("tcp://lab.test:2376", kept, false)
            .expect("tls")
            .endpoint,
        "tcp://lab.test:2376"
    );
    assert_eq!(
        said("ssh://me@lab.test", "{}", false)
            .expect("ssh")
            .endpoint,
        "ssh://me@lab.test"
    );
    for (host, tls, skip, why) in [
        ("tcp://lab.test:2375", "{}", false, "without TLS"),
        ("tcp://lab.test:2376", kept, true, "without TLS"),
        (
            "unix:///var/run/docker.sock",
            "{}",
            false,
            "on this machine",
        ),
        ("ssh://-oProxyCommand=true", "{}", false, "ssh://"),
    ] {
        let refused = said(host, tls, skip).expect_err(host);
        assert!(refused.contains(why), "{host}: {refused}");
    }
}

#[test]
fn what_holds_a_secret_by_its_name_stays_here() {
    for secret in [
        ".git",
        ".env",
        ".env.local",
        ".ENV.production",
        ".envrc",
        ".npmrc",
        ".netrc",
        ".pypirc",
        "server.pem",
        "tls.KEY",
        "id_rsa",
        "id_ed25519.old",
        ".aws",
        ".ssh",
        "credentials.json",
        "release.keystore",
        "prod.tfstate",
        "prod.env",
        ".pgpass",
        ".dev.vars",
        "terraform.tfstate.backup",
        "auth.json",
        "secrets.yml",
    ] {
        assert!(left_out(secret), "{secret}");
    }
    for fine in [
        "environment.ts",
        ".envoy",
        "keys.ts",
        "key.go",
        "monkey",
        "credentials.go",
        "secrets.go",
        "env",
        "git.rs",
        ".github",
        ".gitignore",
        "id_rsa_test.go",
        "package.json",
    ] {
        assert!(!left_out(fine), "{fine}");
    }
}

fn names(copy: &Copied) -> Vec<String> {
    let file = std::fs::File::open(&copy.at).expect("copy");
    tar::Archive::new(flate2::read::GzDecoder::new(file))
        .entries()
        .expect("entries")
        .map(|entry| {
            let entry = entry.expect("entry");
            entry.path().expect("path").display().to_string()
        })
        .collect()
}

/// A copy holds what its folders hold, but what is left out by name and the
/// links that lead out of it; its file goes with it.
#[test]
#[cfg(unix)]
fn a_copy_leaves_out_secrets_and_links_that_lead_out() {
    let dir = tempfile::tempdir().expect("dir");
    let from = dir.path().join("code");
    for (name, body) in [
        ("src/app.sh", "echo app\n"),
        ("src/.env", "TOKEN=x\n"),
        ("deploy/tls.key", "x\n"),
        (".git", "gitdir: /home/u/shop/.git\n"),
    ] {
        let at = from.join(name);
        std::fs::create_dir_all(at.parent().expect("folder")).expect("folder");
        std::fs::write(at, body).expect("file");
    }
    for (to, at) in [
        ("../src/app.sh", "deploy/near"),
        ("../../outside", "deploy/out"),
        ("/etc/passwd", "deploy/absolute"),
        ("../src/../../outside", "deploy/round"),
    ] {
        std::os::unix::fs::symlink(to, from.join(at)).expect("link");
    }
    let at = dir.path().join("copies/code.tar.gz");
    let all = |_: &Path, _: bool| true;
    let copy = copied(&at, &[(from, PathBuf::from("app"), &all)], true).expect("copied");
    assert_eq!(
        names(&copy),
        ["app/deploy", "app/src", "app/src/app.sh", "app/deploy/near"]
            .map(str::to_owned)
            .to_vec()
    );
    let left: Vec<&str> = copy.left.iter().map(String::as_str).collect();
    assert_eq!(
        left,
        [
            "app/.git",
            "app/deploy/absolute",
            "app/deploy/out",
            "app/deploy/round",
            "app/deploy/tls.key",
            "app/src/.env"
        ]
    );
    assert_eq!(copy.whole, "echo app\n".len() as u64);
    drop(copy);
    assert!(!at.exists());
}

#[test]
fn dependencies_built_for_another_machine_are_told_before_a_run() {
    let elf = |machine: u8| {
        let mut head = vec![0x7f, b'E', b'L', b'F', 2, 1, 1];
        head.resize(18, 0);
        head.extend([machine, 0, 0, 0]);
        head
    };
    let built = |heads: &[Vec<u8>]| Native {
        built: heads.iter().filter_map(|head| native_of(head)).collect(),
        ..Native::default()
    };
    let (intel, arm) = (elf(62), elf(183));
    let mac = vec![0xcf, 0xfa, 0xed, 0xfe, 0x0c, 0, 0, 1];
    assert_eq!(built(&[b"exports.a = 1".to_vec()]).unfit("x86_64"), None);
    assert_eq!(built(std::slice::from_ref(&intel)).unfit("x86_64"), None);
    // A package that brings every platform's runs on its own.
    assert_eq!(
        built(&[intel.clone(), arm.clone(), mac.clone()]).unfit("aarch64"),
        None
    );
    for (heads, arch) in [
        (vec![mac], "x86_64"),
        (vec![intel], "aarch64"),
        (vec![arm], "x86_64"),
    ] {
        let why = built(&heads).unfit(arch).expect("unfit");
        assert!(
            why.contains(&format!("the server is linux/{arch}")),
            "{why}"
        );
    }
}

/// How a run ended is what it said of itself: a client that stopped, for
/// whatever reason and with whatever exit, is no red and no green.
#[test]
fn a_run_that_never_said_it_ended_is_not_run() {
    let ended = |err: &str, code: i32| {
        let told = listened(err.as_bytes(), "n0nce", &|| {});
        ended_by(&told.said, Some(code), &told.around)
    };
    assert_eq!(
        ended("\nn0nce began\nwords\nn0nce ended 1\n", 0),
        Ended::Exit(1)
    );
    assert_eq!(ended("\nn0nce began\nn0nce ended 0\n", 255), Ended::Exit(0));
    for (err, code, why) in [
        ("n0nce began\n", 255, "the connection was lost while it ran"),
        (
            "n0nce began\nother ended 1\n",
            1,
            "the connection was lost while it ran",
        ),
        (
            "ssh: connect to host lab.test port 22: Connection refused\n",
            255,
            "the connection was refused",
        ),
        ("lab.test: odd words\n", 1, "its command ended with 1"),
        ("n0nce unfit musl\n", 1, "another C library"),
        ("n0nce unpacked\n", 1, "could not be unpacked"),
    ] {
        let Ended::Failed(said) = ended(err, code) else {
            panic!("{err}");
        };
        assert!(said.contains(why), "{err}: {said}");
        assert!(!said.contains("lab.test"), "no address: {said}");
    }
    // What ssh says around a run names the server: it is no output of it.
    let told = listened(
        &b"Warning: lab.test\nn0nce began\nb\n\nn0nce ended 1\nConnection to lab.test closed\n"[..],
        "n0nce",
        &|| {},
    );
    assert_eq!(told.said, ["began", "ended 1"]);
    assert_eq!(told.rest, b"b\n\n");
}

#[test]
fn a_cache_gives_only_what_the_projects_lock_names() {
    let dir = tempfile::tempdir().expect("dir");
    std::fs::write(
        dir.path().join("Cargo.lock"),
        "[[package]]\nname = \"cfg-if\"\nversion = \"1.0.0\"\n",
    )
    .expect("lock");
    std::fs::write(
        dir.path().join("go.sum"),
        "example.test/Shop/lib v1.2.0 h1:x=\nexample.test/Shop/lib v1.2.0/go.mod h1:y=\n",
    )
    .expect("sum");
    let locks = of_lock(dir.path());
    let takes = |to: &str, own: &str, folder: bool| {
        cache_takes(
            Path::new(to),
            Path::new(own),
            folder,
            (&locks, &BTreeSet::new()),
        )
    };
    let cargo = "/tmp/devflow-cargo/registry";
    assert!(takes(cargo, "cache/index.test-1/cfg-if-1.0.0.crate", false));
    assert!(takes(
        cargo,
        "index/index.test-1/.cache/cf/g-/cfg-if",
        false
    ));
    assert!(!takes(cargo, "cache/index.test-1/other-2.0.0.crate", false));
    assert!(!takes(cargo, "src", true));
    let go = "/tmp/devflow-go/mod";
    for (own, folder) in [
        ("cache", true),
        ("cache/download", true),
        ("cache/download/example.test/!shop", true),
        ("cache/download/example.test/!shop/lib/@v/v1.2.0.zip", false),
        ("cache/download/example.test/!shop/lib/@v/v1.2.0.mod", false),
    ] {
        assert!(takes(go, own, folder), "{own}");
    }
    for (own, folder) in [
        ("cache/vcs", true),
        ("cache/download/other.test", true),
        ("cache/download/example.test/!shop/lib/@v/v1.3.0.zip", false),
        ("example.test", true),
    ] {
        assert!(!takes(go, own, folder), "{own}");
    }
}

#[test]
fn a_docker_that_cannot_hold_a_limit_is_refused() {
    let info = serde_json::json!({ "ServerVersion": "29.0.0", "OSType": "linux",
        "Architecture": "amd64", "MemoryLimit": true, "PidsLimit": false, "CpuCfsQuota": true,
        "SecurityOptions": ["name=seccomp,profile=builtin", "name=rootless"] });
    let facts = facts_of(&info);
    assert!(facts.rootless);
    assert_eq!(facts.arch, "x86_64");
    assert_eq!(facts.lacks, ["processes"]);
    assert!(!facts_of(&serde_json::json!({ "SecurityOptions": ["name=seccomp"] })).rootless);
}

/// Cargo keeps every project's git dependencies in one folder: only the
/// repositories and the commits this project's lock names go.
#[test]
fn another_projects_git_dependencies_stay_here() {
    let dir = tempfile::tempdir().expect("dir");
    let commit = "0123456789abcdef0123456789abcdef01234567";
    std::fs::write(
        dir.path().join("Cargo.lock"),
        format!("[[package]]\nname = \"kept\"\nversion = \"0.1.0\"\nsource = \"git+https://git.test/kept?branch=main#{commit}\"\n"),
    )
    .expect("lock");
    let git = dir.path().join("git");
    for at in [
        "checkouts/kept-0011223344556677/0123456/src",
        "checkouts/kept-0011223344556677/7654321/src",
        "checkouts/private-8899aabbccddeeff/abcdef0/src",
        "db/kept-0011223344556677/objects",
        "db/private-8899aabbccddeeff/objects",
    ] {
        std::fs::create_dir_all(git.join(at)).expect("folder");
        std::fs::write(git.join(at).join("lib.rs"), "x").expect("file");
    }
    let locks = of_lock(dir.path());
    let named = repositories(&git, &locks.commits);
    let to = Path::new(crate::sandbox::CARGO_HOME).join("git");
    let takes = |own: &Path, folder: bool| cache_takes(&to, own, folder, (&locks, &named));
    let at = dir.path().join("copy.tar.gz");
    let copy = copied(&at, &[(git.clone(), PathBuf::from("git"), &takes)], true).expect("copied");
    let files: Vec<String> = names(&copy)
        .into_iter()
        .filter(|name| name.ends_with(".rs"))
        .collect();
    assert_eq!(
        files,
        [
            "git/db/kept-0011223344556677/objects/lib.rs",
            "git/checkouts/kept-0011223344556677/0123456/src/lib.rs"
        ]
    );
}

/// However much a run prints, its end is heard, and what is kept of it has a
/// ceiling.
#[test]
fn a_run_that_prints_without_end_is_still_heard_ending() {
    let mut said = b"n0nce began\n".to_vec();
    said.extend(vec![b'x'; MOST_SAID as usize + 3 * 1024 * 1024]);
    said.extend(b"\nn0nce ended 1\n");
    let heard = std::cell::Cell::new(0);
    let told = listened(&said[..], "n0nce", &|| heard.set(heard.get() + 1));
    assert_eq!(heard.get(), 1);
    assert_eq!(told.said, ["began", "ended 1"]);
    assert!(told.rest.len() as u64 <= MOST_SAID + 64 * 1024);
}

/// A lock that is a link is not read: it may lead to anything.
#[test]
#[cfg(unix)]
fn a_lock_that_is_a_link_names_nothing() {
    let dir = tempfile::tempdir().expect("dir");
    std::os::unix::fs::symlink("/dev/zero", dir.path().join("Cargo.lock")).expect("link");
    assert!(of_lock(dir.path()).crates.is_empty());
    // Nor is one larger than any lock.
    std::fs::remove_file(dir.path().join("Cargo.lock")).expect("link");
    let huge = std::fs::File::create(dir.path().join("Cargo.lock")).expect("lock");
    huge.set_len(MOST_LOCK + 1).expect("size");
    assert!(of_lock(dir.path()).crates.is_empty());
}

/// A context that is gone, or leads elsewhere since the yes, is refused, and
/// the refusal does not name it: it reaches reports.
#[test]
#[cfg(unix)]
fn a_context_that_moved_is_refused_without_its_name() {
    let dir = tempfile::tempdir().expect("dir");
    let docker = dir.path().join("docker");
    let chosen = Server {
        name: "lab-of-mine".to_owned(),
        endpoint: "ssh://lab.test".to_owned(),
    };
    for script in [
        "echo '[{\"Endpoints\":{\"docker\":{\"Host\":\"ssh://other.test\"}}}]'",
        "echo 'context \"lab-of-mine\" does not exist' >&2; exit 1",
    ] {
        crate::agents::tests::written_apart(&docker, &format!("#!/bin/sh\n{script}\n"));
        let why = Reached::to(&chosen, dir.path().as_os_str()).expect_err("refused");
        assert!(why.contains("they choose again"), "{why}");
        assert!(!why.contains("lab"), "{why}");
    }
}

/// What a language needs before its command runs there too: a Python
/// project's venv, made the one `python` runs.
#[test]
fn a_languages_prelude_goes_with_the_command() {
    let seen = Seen {
        prelude: Some("export VENV=1\n".to_owned()),
        ..Seen::default()
    };
    let run = Run {
        name: "n".to_owned(),
        nonce: "n0nce".to_owned(),
        image: "python:3.12",
        tree: Path::new("/w/tree"),
        seen: &seen,
        limits: Limits::default(),
        exploit: ("tests/test_x.py", "test_x"),
        command: "python -m pytest",
    };
    let args = args(&run, "the script", 0);
    assert_eq!(
        args.last().map(String::as_str),
        Some("export VENV=1\npython -m pytest")
    );
}

/// What `DOCKER_HOST` holds with no scheme is an address, as docker reads it.
#[test]
fn a_docker_host_with_no_scheme_is_an_address() {
    for there in [
        "lab",
        "lab:2375",
        "192.0.2.1",
        "192.0.2.1:2375",
        "[2001:db8::1]:2375",
    ] {
        assert!(elsewhere(&as_docker_reads(there)), "{there}");
    }
    for here in [
        "localhost:2375",
        "127.0.0.1",
        "[::1]:2375",
        "/var/run/docker.sock",
        "unix:///var/run/docker.sock",
    ] {
        assert!(!elsewhere(&as_docker_reads(here)), "{here}");
    }
}
