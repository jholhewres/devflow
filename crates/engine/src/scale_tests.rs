use super::*;
use crate::config::{Agent, Config};

/// A diff that adds `lines` lines to `file`.
fn added(file: &str, lines: usize) -> String {
    format!(
        "diff --git a/{file} b/{file}\n--- a/{file}\n+++ b/{file}\n@@ -0,0 +1,{lines} @@\n{}",
        "+a line\n".repeat(lines)
    )
}

fn sized_of(files: &[&str], diff: &str) -> Sized {
    let files: Vec<String> = files.iter().map(|one| (*one).to_owned()).collect();
    sized(&Scale::default(), &files, diff)
}

#[test]
fn a_small_diff_of_docs_and_tests_is_read_by_one_reviewer() {
    let diff = added("docs/guide.md", 10) + &added("tests/a_link_opens.rs", 20);
    let said = sized_of(&["docs/guide.md", "tests/a_link_opens.rs"], &diff);
    assert!(said.one, "{}", said.why);
    assert_eq!(
        said.why,
        "scaled: small diff (30 changed lines), no sensitive path → one reviewer (devflow-all)"
    );
}

#[test]
fn a_diff_touching_a_migration_gets_the_configured_reviewers() {
    let file = "db/migrations/0003_add_owner.rb";
    let said = sized_of(&["docs/guide.md", file], &added(file, 3));
    assert!(!said.one);
    assert!(
        said.why.starts_with(
            "not scaled: db/migrations/0003_add_owner.rb is a sensitive path (*migration*)"
        ),
        "{}",
        said.why
    );
}

#[test]
fn a_diff_past_the_size_gets_the_configured_reviewers() {
    let at_most = SMALL_LINES as usize;
    assert!(sized_of(&["docs/guide.md"], &added("docs/guide.md", at_most)).one);
    let said = sized_of(&["docs/guide.md"], &added("docs/guide.md", at_most + 1));
    assert!(!said.one);
    assert!(
        said.why.contains("81 changed lines, past 80"),
        "{}",
        said.why
    );
}

#[test]
fn the_lines_are_counted_through_each_hunk() {
    // A removed SQL comment reads like a `---` header; it is still a line.
    let diff = "--- a/q.txt\n+++ b/q.txt\n@@ -1,3 +1,2 @@\n kept\n--- old note\n-gone\n+new\n";
    assert_eq!(changed_lines(diff), Some(3));
    assert_eq!(
        changed_lines(
            "diff --git a/logo.png b/logo.png\nBinary files a/logo.png and b/logo.png differ\n"
        ),
        None
    );
}

#[test]
fn a_pattern_without_a_slash_matches_any_part_of_the_path() {
    for (pattern, path) in [
        ("*auth*", "src/OAuth/mod.rs"),
        ("*.lock", "Cargo.lock"),
        (".env*", "deploy/.env.production"),
        (".github/workflows/**", ".github/workflows/ci.yml"),
        ("requirements*.txt", "requirements-dev.txt"),
    ] {
        assert!(matches(pattern, path), "{pattern} {path}");
    }
    for (pattern, path) in [
        ("*.sql", "docs/sql.md"),
        (".github/workflows/**", "docs/.github/workflows/ci.yml"),
        ("Cargo.toml", "docs/cargo.toml.md"),
    ] {
        assert!(!matches(pattern, path), "{pattern} {path}");
    }
}

#[test]
fn scaled_the_first_reviewers_cli_reads_every_axis_and_unscaled_nothing_changes() {
    let mut config = Config::default();
    config.review.reviewers = vec![
        Reviewer {
            agent: Agent::Codex,
            persona: "devflow-spec".into(),
            model: Some("o3".into()),
        },
        Reviewer {
            agent: Agent::Claude,
            persona: "devflow-security".into(),
            model: None,
        },
    ];
    let one = reviewers(&config.review, true);
    assert_eq!(
        one,
        [Reviewer {
            agent: Agent::Codex,
            persona: ALL_AXES.into(),
            model: Some("o3".into()),
        }]
    );
    assert_eq!(reviewers(&config.review, false), config.review.reviewers);
    assert!(reviewers(&Config::default().review, true).is_empty());
}

#[test]
fn a_rereview_is_read_by_one_reviewer_unless_scale_is_said_off() {
    let mut review = Config::default().review;
    let file = "db/migrations/0003_add_owner.rb".to_owned();
    let diff = added(&file, 200);
    let files = [file];
    let said = chosen(&review, Some("run-1"), &files, &diff).expect("sized");
    assert!(said.one);
    assert_eq!(
        said.why,
        "re-review of run run-1 → one reviewer (devflow-all)"
    );
    assert_eq!(
        chosen(&review, None, &files, &diff),
        None,
        "a first review: off"
    );
    review.scale = Some(Scale::default());
    assert!(!chosen(&review, None, &files, &diff).expect("sized").one);
    review.scale = None;
    review.scale_off = true;
    assert_eq!(chosen(&review, Some("run-1"), &files, &diff), None);
}

/// Ten lines added to `handlers/user.go` from its line 4, the seventh
/// running a command.
const RUNS_A_COMMAND: &str = "diff --git a/handlers/user.go b/handlers/user.go\n\
--- a/handlers/user.go\n\
+++ b/handlers/user.go\n\
@@ -3,0 +4,10 @@ import (\n\
+func Archive(w http.ResponseWriter, r *http.Request) {\n\
+\tname := r.URL.Query().Get(\"name\")\n\
+\tif name == \"\" {\n\
+\t\treturn\n\
+\t}\n\
+\tlog.Printf(\"archiving %s\", name)\n\
+\tout, err := exec.Command(\"tar\", \"-czf\", name).CombinedOutput()\n\
+\tif err != nil {\n\
+\t\thttp.Error(w, string(out), 500)\n\
+\t}\n";

#[test]
fn a_ten_line_diff_running_a_command_in_an_ordinary_file_is_not_small() {
    assert_eq!(
        sink_in(RUNS_A_COMMAND),
        Some(Sink {
            kind: "command",
            file: "handlers/user.go".into(),
            line: 10,
        })
    );
    let said = sized_of(&["handlers/user.go"], RUNS_A_COMMAND);
    assert!(!said.one, "{}", said.why);
    assert_eq!(
        said.why,
        "not scaled: handlers/user.go:10 reaches a sink (command) → the configured reviewers"
    );
}

#[test]
fn the_same_diff_with_sinks_off_is_small() {
    let config =
        crate::config::parse("version: 2\nreview:\n  scale:\n    sinks: false\n").expect("read");
    let scale = config.review.scale.expect("on");
    assert!(!scale.sinks);
    let said = sized(&scale, &["handlers/user.go".to_owned()], RUNS_A_COMMAND);
    assert!(said.one, "{}", said.why);
    assert_eq!(
        said.why,
        "scaled: small diff (10 changed lines), no sensitive path → one reviewer (devflow-all)"
    );
}

/// One hunk of `file` from its line 1: `lines` as given, each with its own
/// `+`, `-` or ` `.
fn hunk(file: &str, lines: &[&str]) -> String {
    let old = lines.iter().filter(|line| !line.starts_with('+')).count();
    let new = lines.iter().filter(|line| !line.starts_with('-')).count();
    format!(
        "diff --git a/{file} b/{file}\n--- a/{file}\n+++ b/{file}\n@@ -1,{old} +1,{new} @@\n{}\n",
        lines.join("\n")
    )
}

#[test]
fn a_removed_line_or_a_sink_named_in_a_comment_makes_no_diff_sensitive() {
    let diff = hunk(
        "handlers/user.go",
        &[
            "-\tout, err := exec.Command(\"tar\", name).CombinedOutput()",
            " \tos.system(name)",
            "+\t// exec.Command used to run tar here",
            "+# subprocess.run(name) is gone",
            "+ * Never pass a name to os.system.",
            "+-- db.Query(name) moved out",
            "+<!-- innerHTML is never set -->",
            "+\tout := archive(name) // no exec.Command any more",
            "+\tsize := 0 /* was os.Open(name) */",
        ],
    );
    assert_eq!(sink_in(&diff), None);
    assert!(sized_of(&["handlers/user.go"], &diff).one);
    let prose = hunk(
        "docs/archive.md",
        &["+Archives run `exec.Command(\"tar\")`."],
    );
    assert_eq!(sink_in(&prose), None);
}

#[test]
fn a_cookie_read_or_a_password_compared_reaches_auth_and_prose_about_a_token_does_not() {
    for (line, kind) in [
        ("+\tc, err := r.Cookie(\"sid\")", "auth"),
        ("+    if user.password == given {", "auth"),
        ("+$id = $_COOKIE['sid'];", "auth"),
        ("+\th := md5.New()", "crypto"),
        ("+\tn := rand.Intn(6)", "crypto"),
    ] {
        let diff = hunk("handlers/user.go", &[line]);
        assert_eq!(sink_in(&diff).map(|sink| sink.kind), Some(kind), "{line}");
    }
    for line in [
        "+\tlog.Printf(\"refreshing the token for %s\", name)",
        "+\ttokenizer := newTokenizer(input)",
        "+\tlet operand = parse(filesystem(root));",
        "+\tcount += 1 # one more token",
        "+\terr := errors.New(\"wrong password\")",
    ] {
        let diff = hunk("handlers/user.go", &[line]);
        assert_eq!(sink_in(&diff), None, "{line}");
    }
}

#[test]
fn a_header_or_a_variable_named_in_a_string_reaches_auth_and_a_sentence_in_one_does_not() {
    for line in [
        "+\tgiven := r.Header.Get(\"Authorization\")",
        "+\tkey := os.Getenv(\"API_TOKEN\")",
        "+    csrf = request.headers['X-CSRF-Token']",
    ] {
        let diff = hunk("handlers/user.go", &[line]);
        assert_eq!(sink_in(&diff).map(|sink| sink.kind), Some("auth"), "{line}");
    }
    for line in [
        "+\tlog.Printf(\"no Authorization header on %s\", name)",
        "+\tname := r.Header.Get(\"X-Request-Id\")",
        "+\tmsg := \"tokens left: \" + left",
    ] {
        let diff = hunk("handlers/user.go", &[line]);
        assert_eq!(sink_in(&diff), None, "{line}");
    }
}

#[test]
fn a_line_that_looks_like_a_header_does_not_move_the_reported_file() {
    // Added lines that read `++ b/docs/notes.md` and `-- a/x` look like a
    // header pair; inside the hunk they are lines of the same Go file.
    let diff = [
        "diff --git a/my handlers/user file.go b/my handlers/user file.go",
        "--- a/my handlers/user file.go\t",
        "+++ b/my handlers/user file.go\t",
        "@@ -1,2 +1,5 @@",
        " package handlers",
        "+--- a/x",
        "+++ b/docs/notes.md",
        "\\ No newline at end of file",
        "+\tout, _ := exec.Command(name).Output()",
        " }",
    ]
    .join("\n");
    assert_eq!(
        sink_in(&diff),
        Some(Sink {
            kind: "command",
            file: "my handlers/user file.go".into(),
            line: 4,
        })
    );
}

/// `secret` and `credential` are auth words as `token` is: a word of a name
/// in code, never a longer word, a sentence in a string or a comment.
#[test]
fn a_secret_or_a_credential_named_in_code_reaches_auth() {
    for line in [
        "let secret = vault.read(name);",
        "client_secret: config.get(\"CLIENT_SECRET\"),",
        "creds := loadCredentials(path)",
        "def rotate_credential(user):",
    ] {
        assert_eq!(sink_of(line), Some("auth"), "{line}");
    }
    for line in [
        "let secretary = staff.first();",
        "log.info(\"no secret was printed\")",
        "// the credential lives in the vault",
    ] {
        assert_eq!(sink_of(line), None, "{line}");
    }
}

/// A Rust lifetime or label opens no string: the auth word after it is
/// still code. A string that opens with a word stays a string.
#[test]
fn a_rust_lifetime_hides_no_auth_word_after_it() {
    for line in [
        "fn verify<'a>(password: &'a str) -> bool {",
        "fn check<'a, 'b>(token: &'b str, _: &'a str) {",
        "impl<'a> Store<'a> { fn cookie(&self) {} }",
        "fn keep<T: 'static>(secret: T) {",
    ] {
        assert_eq!(sink_of(line), Some("auth"), "{line}");
    }
    for line in [
        "msg = 'tokens left: ' + left",
        "let c = 'a'; // a password",
        "print('no password here, ' + name)",
    ] {
        assert_eq!(sink_of(line), None, "{line}");
    }
}

/// Node's `exec(`, `execSync(` and `spawn(` run a command when called on
/// their own; a method of that name (`regex.exec(`), a path's
/// (`thread::spawn(`) or a function of that name being defined runs none.
#[test]
fn a_bare_exec_or_spawn_runs_a_command_and_a_method_of_that_name_does_not() {
    for line in [
        "exec(`tar -czf ${name}`, done);",
        "const out = execSync('ls ' + dir);",
        "const child = spawn(shell, ['-c', cmd]);",
        "await execFile(bin, args)",
    ] {
        assert_eq!(sink_of(line), Some("command"), "{line}");
    }
    for line in [
        "const match = pattern.exec(input);",
        "let handle = thread::spawn(move || work());",
        "tokio::spawn(async move { serve().await });",
        "function exec(task) {",
        "async fn spawn(&self) -> Job {",
        "$stmt = $pdo->exec($query);",
    ] {
        assert_eq!(sink_of(line), None, "{line}");
    }
}

/// `Command::new` runs a command only when the file the diff shows brings
/// in `process::Command`: a type of the same name (clap's) runs none, and a
/// line alone cannot tell which it is.
#[test]
fn command_new_runs_a_command_only_where_the_file_imports_process_command() {
    let runs = hunk(
        "src/archive.rs",
        &[
            " use std::process::{Command, Stdio};",
            " ",
            "+let out = Command::new(\"tar\").arg(name).output()?;",
        ],
    );
    assert_eq!(
        sink_in(&runs),
        Some(Sink {
            kind: "command",
            file: "src/archive.rs".into(),
            line: 3,
        })
    );
    let tokio = hunk(
        "src/archive.rs",
        &[
            "+use tokio::process::Command;",
            "+let child = Command::new(bin);",
        ],
    );
    assert_eq!(sink_in(&tokio).map(|sink| sink.kind), Some("command"));
    let clap = hunk(
        "src/cli.rs",
        &[
            " use clap::Command;",
            "+let app = Command::new(\"devflow\");",
        ],
    );
    assert_eq!(sink_in(&clap), None);
    // Brought in by another file of the same diff, it is not this one's.
    let elsewhere = format!(
        "{}{}",
        hunk("src/run.rs", &[" use std::process::Command;"]),
        hunk("src/cli.rs", &["+let app = Command::new(\"devflow\");"])
    );
    assert_eq!(sink_in(&elsewhere), None);
    assert_eq!(sink_of("let out = Command::new(\"tar\").output()?;"), None);
}
