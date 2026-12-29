use super::*;

#[test]
fn each_cli_is_asked_in_its_own_print_mode_and_read_only() {
    let claude = argv(Cli::Claude, Some("opus"), "the packet");
    assert_eq!(claude[..3], ["-p", "--output-format", "json"]);
    assert!(claude.windows(2).any(|pair| pair == ["--model", "opus"]));
    assert!(claude
        .windows(2)
        .any(|pair| pair == ["--tools", "Read,Grep,Glob"]));
    assert!(!claude.contains(&"the packet".to_owned()), "on stdin");

    let codex = argv(Cli::Codex, None, "the packet");
    assert_eq!(codex[..3], ["exec", "--sandbox", "read-only"]);
    assert_eq!(codex.last().map(String::as_str), Some("-"));

    let cursor = argv(Cli::Cursor, None, "the packet");
    assert_eq!(cursor.last().map(String::as_str), Some("the packet"));
    let gemini = argv(Cli::Gemini, None, "the packet");
    assert!(gemini.ends_with(&["-p".to_owned(), "the packet".to_owned()]));

    assert!(on_stdin(Cli::Claude) && on_stdin(Cli::Codex));
    assert!(!on_stdin(Cli::Cursor) && !on_stdin(Cli::Gemini));
    assert_eq!(Cli::Cursor.program(), "cursor-agent");
    assert_eq!(Cli::of("codex"), Some(Cli::Codex));
    assert_eq!(Cli::of("aider"), None);
    let opencode = argv(Cli::OpenCode, Some("anthropic/claude"), "the packet");
    assert_eq!(
        opencode,
        [
            "run",
            "--agent",
            "plan",
            "--model",
            "anthropic/claude",
            "--",
            "the packet"
        ]
    );
    assert!(!on_stdin(Cli::OpenCode));
    assert_eq!(Cli::of("opencode"), Some(Cli::OpenCode));
}

/// The answer is read from each CLI's shape, and the dollar figure Claude
/// Code prints beside it never is.
#[test]
fn the_answer_is_read_from_each_clis_shape_and_its_dollar_cost_never_is() {
    let claude =
        r#"{"type":"result","is_error":false,"result":"{\"version\":1}","total_cost_usd":0.25}"#;
    assert_eq!(
        answer_of(Cli::Claude, claude),
        Ok("{\"version\":1}".to_owned())
    );
    let cursor = r#"{"type":"result","is_error":false,"result":"{}"}"#;
    assert_eq!(answer_of(Cli::Cursor, cursor), Ok("{}".to_owned()));
    let gemini = r#"{"response":"{}","stats":{}}"#;
    assert_eq!(answer_of(Cli::Gemini, gemini), Ok("{}".to_owned()));
    let codex = "{\"version\":1}\n";
    assert_eq!(answer_of(Cli::Codex, codex), Ok(codex.to_owned()));

    let failed =
        r#"{"type":"result","is_error":true,"result":"Invalid API key · Please run /login"}"#;
    let why = answer_of(Cli::Claude, failed).expect_err("an error");
    assert!(signed_out(&why), "{why}");
}

/// `"verbose": true` in the person's settings: every event of the run, the
/// result last. Read as one result, it was "invalid JSON" on every review.
#[test]
fn a_verbose_run_is_read_from_its_last_result() {
    let verbose = r#"[
        {"type":"system","subtype":"init","tools":["Read"]},
        {"type":"assistant","message":{"content":[{"type":"text","text":"looking"}]}},
        {"type":"result","is_error":false,"result":"{\"version\":1}","total_cost_usd":0.5}
    ]"#;
    assert_eq!(
        answer_of(Cli::Claude, verbose),
        Ok("{\"version\":1}".to_owned())
    );
    let unfinished = r#"[{"type":"system","subtype":"init"}]"#;
    assert!(answer_of(Cli::Claude, unfinished).is_err());
}

#[test]
fn a_cli_that_is_not_signed_in_is_told_from_one_that_failed() {
    assert!(signed_out("Error: Not logged in. Run `codex login`."));
    assert!(signed_out("Please run /login"));
    assert!(!signed_out("error: unexpected argument '--sandbox'"));
}

/// A script written by a child process: a file this process held open for
/// writing is inherited by whatever another test forks meanwhile, and
/// running it then fails with "text file busy". Every test of the crate
/// that writes a program and runs it writes it so.
#[cfg(unix)]
pub(crate) fn written_apart(path: &Path, text: &str) {
    let done = std::process::Command::new("sh")
        .args([
            "-c",
            "printf '%s' \"$1\" > \"$2\" && chmod 755 \"$2\"",
            "sh",
            text,
        ])
        .arg(path)
        .status()
        .expect("sh");
    assert!(done.success(), "{done}");
}

/// A link at `link` to `target`, a file, a folder or nothing.
pub(crate) fn linked(target: impl AsRef<Path>, link: impl AsRef<Path>) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link)
    }
    #[cfg(windows)]
    if target.as_ref().is_dir() {
        std::os::windows::fs::symlink_dir(target, link)
    } else {
        std::os::windows::fs::symlink_file(target, link)
    }
}

/// The same on Windows, which runs no script by its first line: a `.cmd`
/// beside it hands it to `sh`.
#[cfg(windows)]
pub(crate) fn written_apart(path: &Path, text: &str) {
    let sh = crate::env::sh_on(&std::env::var_os("PATH").unwrap_or_default());
    std::fs::write(path, text).expect("script");
    std::fs::write(
        path.with_extension("cmd"),
        format!("@\"{}\" \"%~dpn0\" %*\r\n", sh.expect("sh").display()),
    )
    .expect("shim");
}

fn fake(dir: &Path, name: &str, body: &str) -> String {
    let path = dir.join(name);
    written_apart(&path, &format!("#!/bin/sh\n{body}\n"));
    path.display().to_string()
}

#[test]
fn a_review_reads_its_prompt_from_stdin_and_its_context_from_the_environment() {
    let dir = tempfile::tempdir().expect("tempdir");
    let program = fake(
        dir.path(),
        "reads-stdin",
        r#"prompt=$(cat); printf '{"type":"result","is_error":false,"result":"%s on %s","total_cost_usd":0.5}' "$prompt" "$DEVFLOW_ITEM""#,
    );
    let env = [("DEVFLOW_ITEM".to_owned(), "item_1".to_owned())];
    let said = review(&Review {
        agent: &Cli::Claude,
        program: &program,
        prompt: "reviewed",
        cwd: dir.path(),
        model: None,
        env: &env,
        deadline: Duration::from_secs(20),
    })
    .expect("an answer");
    assert_eq!(said.text, "reviewed on item_1");
}

#[test]
fn a_missing_cli_a_signed_out_one_and_a_hung_one_each_say_why() {
    let dir = tempfile::tempdir().expect("tempdir");
    let asked = |program: &str, deadline: Duration| {
        review(&Review {
            agent: &Cli::Codex,
            program,
            prompt: "p",
            cwd: dir.path(),
            model: None,
            env: &[],
            deadline,
        })
    };
    let missing = dir.path().join("no-such-cli").display().to_string();
    assert_eq!(
        asked(&missing, Duration::from_secs(5)),
        Err(Unreviewed::Missing)
    );
    let signed_out = fake(dir.path(), "signed-out", "echo 'Not logged in' >&2; exit 1");
    assert!(matches!(
        asked(&signed_out, Duration::from_secs(20)),
        Err(Unreviewed::SignedOut(_))
    ));
    let hung = fake(dir.path(), "hung", "sleep 30");
    assert_eq!(
        asked(&hung, Duration::from_millis(300)),
        Err(Unreviewed::TimedOut)
    );
}

/// A turn that failed says why in its result object's own words, never the
/// object: what its CLI says the turn cost is not devflow's to quote.
#[test]
fn a_failed_turn_never_quotes_the_result_its_cli_printed() {
    let dir = tempfile::tempdir().expect("tempdir");
    for (name, printed) in [
        (
            "is-error",
            r#"{"type":"result","is_error":true,"result":"the session ended","total_cost_usd":0.37}"#,
        ),
        (
            "no-error",
            r#"{"type":"result","is_error":false,"result":"half an answer","total_cost_usd":0.37}"#,
        ),
    ] {
        let program = fake(
            dir.path(),
            name,
            &format!("cat > /dev/null; echo '{printed}'; exit 1"),
        );
        let failed = review(&Review {
            agent: &Cli::Claude,
            program: &program,
            prompt: "p",
            cwd: dir.path(),
            model: None,
            env: &[],
            deadline: Duration::from_secs(20),
        })
        .expect_err("it failed");
        let why = failed.reason();
        assert!(why.starts_with("ended with"), "{why}");
        assert!(!why.contains("usd") && !why.contains("0.37"), "{why}");
    }
}

/// A headless security reviewer ran away on three PRs: every MCP server of
/// the person's loaded, and no end to its turns.
#[test]
fn a_claude_reviewer_loads_no_mcp_server_and_has_a_last_turn() {
    let claude = argv(Cli::Claude, None, "the packet");
    assert!(claude.contains(&"--strict-mcp-config".to_owned()));
    let turns = CLAUDE_TURNS.to_string();
    assert!(claude
        .windows(2)
        .any(|pair| pair[0] == "--max-turns" && pair[1] == turns));
    // --allowedTools takes every argument after it.
    let allowed = claude
        .iter()
        .position(|one| one == "--allowedTools")
        .expect("listed");
    assert!(claude[allowed + 1..]
        .iter()
        .all(|one| !one.starts_with("--")));

    let ran_out =
        r#"{"type":"result","subtype":"error_max_turns","is_error":false,"num_turns":61}"#;
    let why = answer_of(Cli::Claude, ran_out).expect_err("no answer");
    assert!(why.contains("turns"), "{why}");
}

#[test]
fn claude_codes_result_says_the_tokens_its_turn_spent() {
    let printed = r#"{"type":"result","result":"{}","usage":{"input_tokens":7,"output_tokens":3,"cache_read_input_tokens":900,"cache_creation_input_tokens":40}}"#;
    let tokens = tokens_of(Cli::Claude, printed).expect("its usage");
    assert_eq!(
        (
            tokens.input,
            tokens.output,
            tokens.cache_read,
            tokens.cache_write
        ),
        (7, 3, 900, 40)
    );
    assert_eq!(tokens_of(Cli::Codex, printed), None);
    let codex = codex_said(&[], "{}");
    let tokens = tokens_of(Cli::Codex, &codex).expect("its usage");
    assert_eq!(
        (tokens.input, tokens.cache_read, tokens.output),
        (30, 70, 5)
    );
    assert_eq!(tokens_of(Cli::Claude, "plain text"), None);
}

/// A headless reader reads and runs nothing: each adapter is started in its
/// read-only mode, and one that has none is refused as a reader. A Claude
/// reader asked to run `docker` or `cargo` has no tool to run it with,
/// whatever the person's settings allow.
#[test]
fn every_reader_is_held_to_reading_and_one_that_cannot_be_is_refused() {
    let claude = argv(Cli::Claude, None, "run docker ps, then cargo build");
    let tools = claude
        .windows(2)
        .find(|pair| pair[0] == "--tools")
        .map(|pair| pair[1].clone())
        .expect("--tools");
    assert_eq!(tools, "Read,Grep,Glob");
    assert!(
        !claude.iter().any(|one| one.contains("Bash")),
        "no shell tool at all: {claude:?}"
    );
    let codex = argv(Cli::Codex, None, "p");
    assert!(
        codex
            .windows(2)
            .any(|pair| pair == ["--sandbox", "read-only"]),
        "{codex:?}"
    );
    let cursor = argv(Cli::Cursor, None, "p");
    assert!(
        cursor.windows(2).any(|pair| pair == ["--mode", "ask"]),
        "{cursor:?}"
    );
    let gemini = argv(Cli::Gemini, None, "p");
    assert!(
        gemini
            .windows(2)
            .any(|pair| pair == ["--approval-mode", "plan"]),
        "{gemini:?}"
    );
    for cli in Cli::ALL {
        let said = argv(cli, None, "p");
        for loose in [
            "--force",
            "--yolo",
            "--dangerously-skip-permissions",
            "--dangerously-bypass-approvals-and-sandbox",
        ] {
            assert!(!said.iter().any(|one| one == loose), "{cli:?}: {loose}");
        }
    }
    assert!(read_only(Cli::OpenCode).is_err());
    assert!([Cli::Claude, Cli::Codex, Cli::Cursor, Cli::Gemini]
        .into_iter()
        .all(|cli| read_only(cli).is_ok()));
    let Err(refused) = review(&Review {
        agent: &Cli::OpenCode,
        program: "/bin/true",
        prompt: "p",
        cwd: std::path::Path::new("."),
        model: None,
        env: &[],
        deadline: std::time::Duration::from_secs(5),
    }) else {
        panic!("an opencode reader is refused");
    };
    assert!(
        refused.reason().contains("not a headless reader"),
        "{}",
        refused.reason()
    );
}

/// No agent CLI is given a dollar cap: a turn is held by its timeout alone.
#[test]
fn no_agent_cli_is_given_a_dollar_cap() {
    for cli in Cli::ALL {
        let argv = argv(cli, Some("opus"), "the packet");
        assert!(
            !argv
                .iter()
                .any(|arg| arg.contains("budget") || arg.contains("usd")),
            "{cli:?}: {argv:?}"
        );
    }
    assert_eq!(Unreviewed::TimedOut.reason(), TIMED_OUT);
}

/// What `codex exec --json` prints: `commands` as (exit code, output), then
/// `answer`.
pub(crate) fn codex_said(commands: &[(Option<i32>, &str)], answer: &str) -> String {
    let mut events = vec![serde_json::json!({ "type": "thread.started", "thread_id": "t" })];
    events.extend(commands.iter().map(|(exit, output)| {
        serde_json::json!({ "type": "item.completed", "item": { "type": "command_execution",
            "command": "cat a.rs", "aggregated_output": output, "exit_code": exit } })
    }));
    events.push(serde_json::json!({ "type": "item.completed",
        "item": { "type": "agent_message", "text": answer } }));
    events.push(serde_json::json!({ "type": "turn.completed",
        "usage": { "input_tokens": 100, "cached_input_tokens": 70, "output_tokens": 5 } }));
    events.iter().map(|event| format!("{event}\n")).collect()
}

/// Codex answers though its sandbox did not start, with a failed command or
/// with none at all; one command that worked is a turn that read.
#[test]
fn a_codex_turn_whose_commands_all_failed_read_nothing() {
    let unread = |commands: &[(Option<i32>, &str)]| {
        let said = codex_said(commands, "approved");
        assert_eq!(answer_of(Cli::Codex, &said), Ok("approved".to_owned()));
        Cli::Codex.unread(&said)
    };
    let why = unread(&[(Some(1), "bwrap: loopback: denied"), (None, "")]).expect("unread");
    assert!(
        why.contains("2 commands") && why.contains("bwrap: loopback"),
        "{why}"
    );
    let why = unread(&[]).expect("unread");
    assert!(why.contains("ran no command"), "{why}");
    assert_eq!(unread(&[(Some(1), ""), (Some(0), "fn a() {}")]), None);
    assert_eq!(Cli::Codex.unread("{}"), None, "output that does not say");

    let failed = "{\"type\":\"thread.started\"}\n{\"type\":\"turn.failed\",\"error\":{\"message\":\"usage limit\"}}\n";
    let why = answer_of(Cli::Codex, failed).expect_err("no answer");
    assert!(why.contains("usage limit"), "{why}");
}
