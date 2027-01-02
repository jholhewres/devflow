use std::cell::RefCell;

use devflow_engine::Ask;

use super::*;
use crate::consent::How;

use crate::ready::tests::devpits;
use crate::ready::tests::written_apart;

/// No sandbox and no docker on this PATH: the same on every machine.
fn nothing() -> &'static OsStr {
    OsStr::new("")
}

fn wizard() -> Wizard {
    Wizard {
        preset: "recommended".to_owned(),
        no_register: false,
        no_project: false,
        no_jev: false,
        attack: true,
        test: Some("sh \"$DEVFLOW_EXPLOIT\"".to_owned()),
        image: None,
        server: None,
        yes: false,
    }
}

fn project() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join(".devpit/devflow")).unwrap();
    std::fs::write(dir.path().join(".devpit/devflow/devflow.yaml"), devpits()).unwrap();
    std::fs::write(
        dir.path().join("package.json"),
        "{ \"devDependencies\": { \"jest\": \"29\" } }",
    )
    .unwrap();
    dir
}

#[test]
#[cfg_attr(windows, ignore = "the attack does not run on Windows")]
fn the_attack_is_set_up_after_one_yes_on_a_terminal() {
    let dir = project();
    let consent = Consent::at(&dir.path().join("home"));
    let asked = RefCell::new(Vec::new());
    let yes = |question: &str| {
        asked.borrow_mut().push(question.to_owned());
        Ok(true)
    };
    attack(dir.path(), &wizard(), &consent, nothing(), &yes).unwrap();
    assert_eq!(*asked.borrow(), ["Apply it?"], "one yes");
    let project = Project::at(dir.path());
    let State::Valid(text, config) = project.read() else {
        panic!("reads");
    };
    assert!(
        text.contains("# Switched on by the person's click in the devpit app"),
        "{text}"
    );
    let attack = &config.stages.attack;
    assert_eq!(
        attack.test.as_deref(),
        Some("sh \"$DEVFLOW_EXPLOIT\""),
        "the flag over what was found"
    );
    assert!(!text.contains("budget"), "no budget is written: {text}");
    assert!(consent.made(&project.root, Ask::Enable));
    let given = consent.given(&project.root);
    assert!(
        given.iter().all(|one| one.how == How::Terminal),
        "{given:?}"
    );
    assert!(given
        .iter()
        .any(|one| one.what == "enabled" && one.asked_for == "attack"));
}

#[test]
#[cfg_attr(windows, ignore = "the attack does not run on Windows")]
fn a_no_on_the_terminal_writes_nothing() {
    let dir = project();
    let consent = Consent::at(&dir.path().join("home"));
    attack(dir.path(), &wizard(), &consent, nothing(), &|_| Ok(false)).unwrap();
    assert_eq!(
        std::fs::read_to_string(dir.path().join(".devpit/devflow/devflow.yaml")).unwrap(),
        devpits()
    );
    assert!(!consent.made(&Project::at(dir.path()).root, Ask::Enable));
    let refused = attack(dir.path(), &wizard(), &consent, nothing(), &|_| {
        Err("this needs your yes on a terminal".to_owned())
    });
    assert!(refused.is_err(), "no terminal, no yes");
}

/// A project with a runner devflow knows, and no devflow.yaml yet.
fn bare() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("package.json"),
        "{ \"devDependencies\": { \"jest\": \"29\" } }",
    )
    .unwrap();
    dir
}

/// The wizard's project step, each question answered by `answer`: the
/// questions it asked about devflow itself, in order. What an agent tool
/// found on this machine reads in a project is declined and left out.
fn set_up(
    root: &Path,
    consent: &Consent,
    answer: &dyn Fn(&str) -> bool,
) -> Result<Vec<String>, String> {
    let asked = RefCell::new(Vec::new());
    let confirm = |question: &str| {
        if question.starts_with("Add what ") {
            return Ok(false);
        }
        asked.borrow_mut().push(question.to_owned());
        Ok(answer(question))
    };
    super::project(
        root,
        Preset::Recommended,
        consent,
        nothing(),
        Yes::Person,
        &confirm,
    )?;
    Ok(asked.into_inner())
}

/// `devflow setup --attack` with no flag: the questions it asked.
fn asked_again(root: &Path, consent: &Consent) -> Vec<String> {
    let how = Wizard {
        test: None,
        ..wizard()
    };
    let asked = RefCell::new(Vec::new());
    let confirm = |question: &str| {
        asked.borrow_mut().push(question.to_owned());
        Ok(false)
    };
    attack(root, &how, consent, nothing(), &confirm).unwrap();
    asked.into_inner()
}

const SWITCH: &str = "Switch devflow on in this project, on this machine?";

#[test]
#[cfg_attr(windows, ignore = "the attack does not run on Windows")]
fn the_switchs_yes_readies_the_attack_too() {
    let dir = bare();
    let consent = Consent::at(&dir.path().join("home"));
    let asked = set_up(dir.path(), &consent, &|_| true).unwrap();
    assert_eq!(asked, ["\nWrite these files?", SWITCH], "no question more");

    let project = Project::at(dir.path());
    let State::Valid(_, config) = project.read() else {
        panic!("reads");
    };
    assert!(config.enabled && consent.made(&project.root, Ask::Enable));
    assert_eq!(
        config.stages.attack.test.as_deref(),
        Some("npx jest \"$DEVFLOW_EXPLOIT\""),
        "the exploit test found is written with the switch"
    );
    let given = consent.given(&project.root);
    for what in ["enabled", "stages.attack"] {
        assert!(
            given.iter().any(|one| one.what == what
                && one.how == How::Terminal
                && one.asked_for == "setup"),
            "{what}: {given:?}"
        );
    }
    assert_eq!(
        asked_again(dir.path(), &consent),
        [""; 0],
        "`devflow setup --attack` has nothing to ask"
    );
}

/// A folder holding a gitleaks that does nothing: the wizard's whole PATH.
fn gitleaks_here() -> tempfile::TempDir {
    let bin = tempfile::tempdir().unwrap();
    let program = bin.path().join("gitleaks");
    written_apart(&program, "#!/bin/sh\nexit 0\n");
    bin
}

/// A scanner on the wizard's PATH is asked about on its own, before the
/// files are shown: a yes adds its check to what is written, a no leaves it
/// out.
#[test]
fn a_scanner_found_is_added_only_after_its_own_yes() {
    let bin = gitleaks_here();
    for yes in [true, false] {
        let dir = bare();
        let consent = Consent::at(&dir.path().join("home"));
        let asked = RefCell::new(Vec::new());
        let confirm = |question: &str| {
            if question.starts_with("Add what ") {
                return Ok(false);
            }
            asked.borrow_mut().push(question.to_owned());
            Ok(!question.starts_with("Add the ") || yes)
        };
        super::project(
            dir.path(),
            Preset::Recommended,
            &consent,
            bin.path().as_os_str(),
            Yes::Person,
            &confirm,
        )
        .unwrap();
        assert_eq!(
            *asked.borrow(),
            ["Add the gitleaks check?", "\nWrite these files?", SWITCH]
        );
        let State::Valid(_, config) = Project::at(dir.path()).read() else {
            panic!("reads");
        };
        let gitleaks = config
            .stages
            .execution
            .checks
            .iter()
            .find(|one| one.name == "gitleaks");
        assert_eq!(
            gitleaks.is_some(),
            yes,
            "{:?}",
            config.stages.execution.checks
        );
    }
}

/// `root`'s devflow.yaml, as the wizard's preset wrote it and left off,
/// then made the project's own: a comment and a field of theirs.
fn made_their_own(root: &Path) -> String {
    let file = root.join(".devflow/devflow.yaml");
    let written = std::fs::read_to_string(&file).unwrap();
    let theirs = written
        .replace(
            "version: 2\n",
            "version: 2\n# Ours: the security team reads every review.\n",
        )
        .replace("block_on: [critical, high]", "block_on: [critical]");
    assert_ne!(theirs.matches("Ours").count(), 0, "{written}");
    assert!(theirs.contains("block_on: [critical]"), "{written}");
    std::fs::write(&file, &theirs).unwrap();
    theirs
}

#[test]
fn a_project_set_up_but_off_is_switched_on_as_its_file_stands() {
    let dir = bare();
    let consent = Consent::at(&dir.path().join("home"));
    // Written, and the switch declined: set up, and off.
    set_up(dir.path(), &consent, &|question| question != SWITCH).unwrap();
    let theirs = made_their_own(dir.path());
    let project = Project::at(dir.path());

    // What the yes does is said before it is asked.
    let (shown, _) = crate::ready::wanted(&project, &consent, nothing(), false)
        .unwrap()
        .for_wizard()
        .question(&project);
    // The exploit test is for an attack, and none runs on Windows.
    let attacks = !cfg!(windows);
    for (said, here) in [
        ("switches devflow on in this project on this machine", true),
        (
            "sets the exploit test to `npx jest \"$DEVFLOW_EXPLOIT\"`",
            attacks,
        ),
        ("declining leaves devflow off", true),
    ] {
        assert_eq!(shown.contains(said), here, "{said}: {shown}");
    }

    let asked = set_up(dir.path(), &consent, &|_| true).unwrap();
    assert_eq!(asked, [SWITCH], "the file is not written again");
    let State::Valid(text, config) = project.read() else {
        panic!("reads");
    };
    assert!(config.enabled && consent.made(&project.root, Ask::Enable));
    assert_eq!(
        config.stages.attack.test.as_deref(),
        attacks.then_some("npx jest \"$DEVFLOW_EXPLOIT\"")
    );
    assert_eq!(
        config.review.block_on.len(),
        1,
        "their field: {:?}",
        config.review.block_on
    );
    // Only the lines the yes set differ from their file.
    let kept: Vec<&str> = theirs
        .lines()
        .filter(|line| *line != "enabled: false")
        .collect();
    let now: Vec<&str> = text
        .lines()
        .filter(|line| *line != "enabled: true" && !line.trim_start().starts_with("test: "))
        .collect();
    assert_eq!(now, kept, "{text}");
    if attacks {
        assert_eq!(asked_again(dir.path(), &consent), [""; 0]);
    }
}

#[test]
fn a_no_to_the_switch_leaves_devflow_off_and_the_attack_unset() {
    let dir = bare();
    let consent = Consent::at(&dir.path().join("home"));
    let asked = set_up(dir.path(), &consent, &|question| question != SWITCH).unwrap();
    assert_eq!(asked, ["\nWrite these files?", SWITCH]);
    let project = Project::at(dir.path());
    let State::Valid(_, config) = project.read() else {
        panic!("reads");
    };
    assert!(!config.enabled && !consent.made(&project.root, Ask::Enable));
    assert_eq!(config.stages.attack.test, None, "no yes, nothing set");
    assert!(consent.given(&project.root).is_empty());
    assert!(
        consent.answered(&project.root).is_empty(),
        "a no on a terminal answers no part: `devflow setup` asks again"
    );
    if !cfg!(windows) {
        assert_eq!(asked_again(dir.path(), &consent), ["Apply it?"]);
    }
}

#[test]
#[cfg_attr(windows, ignore = "the attack does not run on Windows")]
fn a_runner_devflow_does_not_know_is_said_with_its_command_and_not_asked() {
    let dir = tempfile::tempdir().unwrap();
    let consent = Consent::at(&dir.path().join("home"));
    let asked = set_up(dir.path(), &consent, &|_| true).unwrap();
    assert_eq!(asked, ["\nWrite these files?", SWITCH], "no field is asked");
    let project = Project::at(dir.path());
    let State::Valid(_, config) = project.read() else {
        panic!("reads");
    };
    assert!(config.enabled && consent.made(&project.root, Ask::Enable));
    assert_eq!(config.stages.attack.test, None);
    let unfound = crate::ready::wanted(&project, &consent, nothing(), false)
        .unwrap()
        .unfound()
        .expect("said");
    assert!(
        unfound.contains("`devflow setup --attack --test '<command>'`"),
        "{unfound}"
    );

    // A runner found leaves nothing to say.
    let known = bare();
    let consent = Consent::at(&known.path().join("home"));
    set_up(known.path(), &consent, &|question| question != SWITCH).unwrap();
    let wanted =
        crate::ready::wanted(&Project::at(known.path()), &consent, nothing(), false).unwrap();
    assert_eq!(wanted.unfound(), None);
}

const TARGETS: &str = "Allow these targets, on this machine?";

#[test]
#[cfg_attr(windows, ignore = "the attack does not run on Windows")]
fn the_targets_listed_are_asked_on_their_own_after_the_switch() {
    let dir = bare();
    let consent = Consent::at(&dir.path().join("home"));
    set_up(dir.path(), &consent, &|question| question != SWITCH).unwrap();
    let file = dir.path().join(".devflow/devflow.yaml");
    let listed = format!(
        "{}security:\n  targets:\n    - http://127.0.0.1:8080\n",
        std::fs::read_to_string(&file).unwrap()
    );
    std::fs::write(&file, listed).unwrap();
    let project = Project::at(dir.path());

    // The switch's yes is no yes to the targets.
    let asked = set_up(dir.path(), &consent, &|question| question != TARGETS).unwrap();
    assert_eq!(asked, [SWITCH, TARGETS]);
    assert!(consent.made(&project.root, Ask::Enable));
    assert!(consent.confirmed_targets(&project.root).is_empty());

    // Answered: `devflow setup` does not ask them again, `--attack` does.
    assert_eq!(set_up(dir.path(), &consent, &|_| true).unwrap(), [""; 0]);
    assert_eq!(asked_again(dir.path(), &consent), ["Apply it?"]);

    // Another list is another question, and it is all there is to ask.
    let listed = std::fs::read_to_string(&file).unwrap() + "    - http://127.0.0.1:9090\n";
    std::fs::write(&file, listed).unwrap();
    let (shown, _) = crate::ready::wanted(&project, &consent, nothing(), false)
        .unwrap()
        .for_wizard()
        .question(&project);
    assert!(
        shown.contains(" needs your answer. ") && !shown.contains("is written"),
        "{shown}"
    );
    let asked = set_up(dir.path(), &consent, &|_| true).unwrap();
    assert_eq!(asked, ["Apply it?", TARGETS]);
    assert_eq!(
        consent.confirmed_targets(&project.root),
        ["http://127.0.0.1:8080", "http://127.0.0.1:9090"]
    );
}

#[test]
#[cfg_attr(windows, ignore = "the attack does not run on Windows")]
fn a_project_already_on_is_asked_only_what_the_attack_lacks() {
    let dir = project();
    let consent = Consent::at(&dir.path().join("home"));
    let project = Project::at(dir.path());
    consent.remember(&project.root, Ask::Enable, true).unwrap();

    let (shown, _) = crate::ready::wanted(&project, &consent, nothing(), false)
        .unwrap()
        .for_wizard()
        .question(&project);
    assert!(
        shown.contains("sets the exploit test to `npx jest \"$DEVFLOW_EXPLOIT\"`"),
        "{shown}"
    );
    assert!(shown.contains("declining changes nothing"), "{shown}");
    assert!(!shown.contains("switches devflow on"), "{shown}");

    // A no writes nothing, and devflow stays on.
    let before = std::fs::read_to_string(dir.path().join(".devpit/devflow/devflow.yaml")).unwrap();
    assert_eq!(
        set_up(dir.path(), &consent, &|_| false).unwrap(),
        ["Apply it?"]
    );
    assert_eq!(
        std::fs::read_to_string(dir.path().join(".devpit/devflow/devflow.yaml")).unwrap(),
        before
    );
    assert!(consent.made(&project.root, Ask::Enable));

    assert_eq!(
        set_up(dir.path(), &consent, &|_| true).unwrap(),
        ["Apply it?"]
    );
    let State::Valid(_, config) = project.read() else {
        panic!("reads");
    };
    assert_eq!(
        config.stages.attack.test.as_deref(),
        Some("npx jest \"$DEVFLOW_EXPLOIT\"")
    );
    assert_eq!(
        set_up(dir.path(), &consent, &|_| true).unwrap(),
        [""; 0],
        "on, and the attack ready: nothing to ask"
    );
}

/// The repository's root, where the installer and the docs are.
fn repository() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// What `install.sh` says when it installs the binary at `from`, or only
/// says what it would do: its lines.
fn installed(from: &Path, home: &Path, dry: bool) -> Vec<String> {
    let mut installer = std::process::Command::new("sh");
    installer
        .arg(repository().join("install.sh"))
        .arg(format!("--from={}", from.display()))
        .arg(format!("--bin-dir={}", home.join("bin").display()))
        .arg("--no-register")
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("TMPDIR", home);
    if dry {
        installer.arg("--dry-run");
    }
    let ran = installer.output().unwrap();
    assert!(ran.status.success(), "{ran:?}");
    String::from_utf8_lossy(&ran.stdout)
        .lines()
        .map(str::to_owned)
        .collect()
}

#[test]
fn the_installer_ends_by_naming_devflow_setup_as_the_next_step() {
    let home = tempfile::tempdir().unwrap();
    let binary = home.path().join("built");
    written_apart(&binary, "#!/bin/sh\necho 'devflow 0.0.0'\n");

    let said = installed(&binary, home.path(), false);
    assert!(home.path().join("bin/devflow").is_file(), "{said:?}");
    let last = said.last().expect("says something");
    assert!(
        last.contains("next") && last.contains("`devflow setup`"),
        "{said:?}"
    );

    // Nothing installed, no next step.
    let said = installed(&binary, home.path(), true);
    assert!(
        said.iter().all(|line| !line.contains("devflow setup")),
        "{said:?}"
    );
}

/// Writes `body` to `path` as a program anyone may run.
fn program(path: &Path, body: &str) {
    written_apart(path, body);
}

/// What `install.sh` says installing release `latest`, or `pinned` when
/// given as `--version`, served with its checksums.txt and no signature by
/// a `curl` first on the PATH, beside a `minisign` that holds no signature
/// good; and whether it installed.
fn installed_unsigned(pinned: Option<&str>, latest: &str) -> (bool, String) {
    use sha2::{Digest, Sha256};
    let home = tempfile::tempdir().unwrap();
    let (release, shims, pkg) = (
        home.path().join("release"),
        home.path().join("shims"),
        home.path().join("pkg"),
    );
    for folder in [&release, &shims, &pkg] {
        std::fs::create_dir_all(folder).unwrap();
    }
    let version = pinned.unwrap_or(latest);
    let os = match std::env::consts::OS {
        "macos" => "darwin",
        other => other,
    };
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    };
    let archive = format!("devflow_{version}_{os}_{arch}.tar.gz");
    program(
        &pkg.join("devflow"),
        &format!("#!/bin/sh\necho 'devflow {version}'\n"),
    );
    let packed = std::process::Command::new("tar")
        .arg("czf")
        .arg(release.join(&archive))
        .arg("-C")
        .arg(&pkg)
        .arg("devflow")
        .status()
        .unwrap();
    assert!(packed.success());
    let sum = Sha256::digest(std::fs::read(release.join(&archive)).unwrap());
    let sum: String = sum.iter().map(|byte| format!("{byte:02x}")).collect();
    std::fs::write(release.join("checksums.txt"), format!("{sum}  {archive}\n")).unwrap();
    let base = "https://github.com/jholhewres/devflow/releases";
    program(
        &shims.join("curl"),
        &format!(
            "#!/bin/sh\nout=; url=\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    -o) out=$2; shift ;;\n    \
             https://*) url=$1 ;;\n  esac\n  shift\ndone\ncase \"$url\" in\n  {base}/latest) \
             printf '%s' '{base}/tag/v{latest}' ;;\n  {base}/download/v{version}/*)\n    \
             file=\"{}/${{url##*/}}\"\n    [ -f \"$file\" ] || exit 22\n    cp \"$file\" \"$out\" ;;\n  \
             *) exit 22 ;;\nesac\n",
            release.display()
        ),
    );
    program(&shims.join("minisign"), "#!/bin/sh\nexit 1\n");
    let path = std::env::var_os("PATH").unwrap_or_default();
    let mut every = vec![shims.clone()];
    every.extend(std::env::split_paths(&path));
    let mut installer = std::process::Command::new("sh");
    installer
        .arg(repository().join("install.sh"))
        .arg(format!("--bin-dir={}", home.path().join("bin").display()))
        .arg("--no-register")
        .env("PATH", std::env::join_paths(every).unwrap())
        .env("HOME", home.path())
        .env("USERPROFILE", home.path())
        .env("TMPDIR", home.path())
        .env_remove("DEVFLOW_VERSION");
    if let Some(version) = pinned {
        installer.arg(format!("--version={version}"));
    }
    let ran = installer.output().unwrap();
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&ran.stdout),
        String::from_utf8_lossy(&ran.stderr)
    );
    let installed = home.path().join("bin/devflow").is_file();
    assert_eq!(ran.status.success(), installed, "{said}");
    (installed, said)
}

/// With minisign installed, a release pinned before 0.8.0, which was
/// released unsigned, goes on by its checksum and says so in one line; one
/// from 0.8.0 on with no signature is still refused, and so is one before
/// it that was not pinned but learned as the latest.
#[test]
#[cfg_attr(
    windows,
    ignore = "install.sh is not for Windows; .github/install-test.ps1 tests install.ps1"
)]
fn the_installer_takes_a_release_pinned_before_signing_by_its_checksum_alone() {
    let (installed, said) = installed_unsigned(Some("0.7.6"), "0.8.0");
    assert!(installed, "{said}");
    let unsigned: Vec<&str> = said
        .lines()
        .filter(|line| line.contains("released unsigned"))
        .collect();
    assert_eq!(unsigned.len(), 1, "{said}");
    assert!(unsigned[0].contains("v0.7.6"), "{said}");
    assert!(said.contains("checksum verified"), "{said}");

    for (pinned, latest) in [
        (Some("0.8.0"), "0.8.0"),
        (Some("0.10.1"), "0.10.1"),
        (None, "0.7.6"),
    ] {
        let (installed, said) = installed_unsigned(pinned, latest);
        assert!(!installed, "{pinned:?} {latest}: {said}");
        assert!(
            said.contains("has no checksums.txt.minisig: refusing to install it unsigned"),
            "{pinned:?} {latest}: {said}"
        );
    }
}

/// The flags a page writes after `devflow setup`, each up to where its
/// command ends: the line, the backtick that closes it, or a comment.
fn flags_of_setup(page: &str) -> Vec<String> {
    page.lines()
        .flat_map(|line| {
            line.match_indices("devflow setup").map(|(at, _)| {
                let rest = &line[at..];
                rest.split(['`', '#', '&', ';', '|']).next().unwrap_or(rest)
            })
        })
        .flat_map(str::split_whitespace)
        .filter(|word| word.starts_with("--"))
        .map(|word| word.split('=').next().unwrap_or(word).to_owned())
        .collect()
}

/// The pages a person reads to run devflow: the READMEs, docs/ and the
/// flow's skills.
fn pages() -> Vec<std::path::PathBuf> {
    let root = repository();
    let mut pages = vec![root.join("README.md"), root.join("README.pt-BR.md")];
    let within = |folder: &Path| -> Vec<std::path::PathBuf> {
        std::fs::read_dir(folder)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect()
    };
    pages.extend(
        within(&root.join("docs"))
            .into_iter()
            .filter(|page| page.extension().is_some_and(|kind| kind == "md")),
    );
    pages.extend(
        within(&root.join("flow/skills"))
            .into_iter()
            .map(|skill| skill.join("SKILL.md")),
    );
    pages
}

#[test]
fn the_docs_name_no_flag_devflow_setup_does_not_have() {
    use clap::CommandFactory;
    let devflow = crate::Cli::command();
    let setup = devflow.find_subcommand("setup").expect("setup");
    let known: Vec<String> = setup
        .get_arguments()
        .chain(devflow.get_arguments().filter(|flag| flag.is_global_set()))
        .filter_map(|flag| flag.get_long())
        .map(|long| format!("--{long}"))
        .collect();
    assert!(known.contains(&"--attack".to_owned()), "{known:?}");

    let mut named = 0;
    for page in pages() {
        let text = std::fs::read_to_string(&page).unwrap_or_else(|why| panic!("{page:?}: {why}"));
        for flag in flags_of_setup(&text) {
            named += 1;
            assert!(
                known.contains(&flag),
                "{} names `devflow setup {flag}`, which the command does not have",
                page.display()
            );
        }
    }
    assert!(named > 0, "the docs name `devflow setup --attack`");
}

/// Abuse case: `--test` and `--image` always count. Given for a field set
/// to something else, each is asked as what it replaces, in one question;
/// where nobody can be asked, it is refused with the command that sets it,
/// and nothing is written. The same value again asks nothing, and
/// `--image` counts where docker is not here too.
#[test]
#[cfg_attr(windows, ignore = "the attack does not run on Windows")]
fn a_flag_for_a_field_already_set_is_asked_as_a_replacement_or_refused_with_its_command() {
    let dir = project();
    let consent = Consent::at(&dir.path().join("home"));
    let project = Project::at(dir.path());
    let attack_said = || match project.read() {
        State::Valid(_, config) => config.stages.attack.clone(),
        _ => panic!("reads"),
    };
    let file = || std::fs::read_to_string(dir.path().join(".devpit/devflow/devflow.yaml")).unwrap();
    let first = Wizard {
        image: Some("node:22".to_owned()),
        ..wizard()
    };
    attack(dir.path(), &first, &consent, nothing(), &|_| Ok(true)).unwrap();
    assert_eq!(
        attack_said().test.as_deref(),
        Some("sh \"$DEVFLOW_EXPLOIT\"")
    );
    assert_eq!(attack_said().image.as_deref(), Some("node:22"));
    let asked = RefCell::new(Vec::new());
    let yes = |question: &str| {
        asked.borrow_mut().push(question.to_owned());
        Ok(true)
    };
    attack(dir.path(), &first, &consent, nothing(), &yes).unwrap();
    assert!(
        asked.borrow().is_empty(),
        "the same again: {:?}",
        asked.borrow()
    );

    let other = Wizard {
        test: Some("npx jest \"$DEVFLOW_EXPLOIT\"".to_owned()),
        image: Some("node:24".to_owned()),
        ..wizard()
    };
    let before = file();
    let refused = attack(dir.path(), &other, &consent, nothing(), &|_| {
        Err("this needs your yes on a terminal".to_owned())
    })
    .unwrap_err();
    for line in [
        "devflow config set stages.attack.test 'npx jest \"$DEVFLOW_EXPLOIT\"'",
        "devflow config set stages.attack.image 'node:24'",
    ] {
        assert!(refused.contains(line), "{line}: {refused}");
    }
    assert_eq!(file(), before, "nothing written");
    // A value holding a quote is said as one word of the shell all the same.
    let quote = Wizard {
        test: Some("sh -c 'go test \"$DEVFLOW_EXPLOIT\"'".to_owned()),
        ..wizard()
    };
    let refused = attack(dir.path(), &quote, &consent, nothing(), &|_| {
        Err("this needs your yes on a terminal".to_owned())
    })
    .unwrap_err();
    let line =
        r#"`devflow config set stages.attack.test 'sh -c '\''go test "$DEVFLOW_EXPLOIT"'\'''`"#;
    assert!(refused.contains(line), "{line}: {refused}");
    let word = line
        .trim_matches('`')
        .trim_start_matches("devflow config set stages.attack.test ");
    let said = std::process::Command::new("sh")
        .args(["-c", &format!("printf %s {word}")])
        .output()
        .expect("sh");
    assert_eq!(
        String::from_utf8_lossy(&said.stdout),
        "sh -c 'go test \"$DEVFLOW_EXPLOIT\"'"
    );

    attack(dir.path(), &other, &consent, nothing(), &yes).unwrap();
    assert_eq!(
        *asked.borrow(),
        ["Replace `sh \"$DEVFLOW_EXPLOIT\"` with `npx jest \"$DEVFLOW_EXPLOIT\"` and `node:22` with `node:24`?"]
    );
    assert_eq!(
        attack_said().test.as_deref(),
        Some("npx jest \"$DEVFLOW_EXPLOIT\"")
    );
    assert_eq!(attack_said().image.as_deref(), Some("node:24"));
}

/// `--yes` allows the loopback target listed and leaves the other, which
/// is not kept and is asked again; a command not found stays unanswered.
#[test]
#[cfg_attr(windows, ignore = "the attack does not run on Windows")]
fn an_agents_yes_leaves_a_target_off_loopback_and_what_was_not_found() {
    use crate::yes::Yes;
    let dir = project();
    let consent = Consent::at(&dir.path().join("home"));
    let project = Project::at(dir.path());
    let (near, far) = ("http://127.0.0.1:8080", "http://shop-api:8000");
    let mut wanted = crate::ready::wanted(&project, &consent, nothing(), true).unwrap();
    wanted.test = Some(None);
    wanted.targets = vec![near.to_owned(), far.to_owned()];
    wanted.listed = wanted.targets.clone();
    wanted.found = [(
        "http://shop-api:8000".to_owned(),
        vec!["172.18.0.3".parse().unwrap()],
    )]
    .into();
    let (agents, left) = wanted.for_agent();
    assert_eq!(left.len(), 2, "{left:?}");
    assert!(
        left[0].contains("http://shop-api:8000 → 172.18.0.3"),
        "{left:?}"
    );
    assert!(left[0].contains("only the person"), "{left:?}");
    assert!(left[1].contains("--test '<command>'"), "{left:?}");

    let yes = |_: &str| Ok(true);
    let applied = asked(&project, &consent, &agents, "Apply it?", Yes::Agent, &yes)
        .unwrap()
        .expect("applied");
    assert_eq!(applied.targets, [near]);
    assert_eq!(consent.confirmed_targets(&project.root), [near]);
    let given = consent.given(&project.root);
    assert!(given.iter().all(|one| one.how == How::Agent), "{given:?}");
    assert!(!consent.answered(&project.root).contains("test"));
}
