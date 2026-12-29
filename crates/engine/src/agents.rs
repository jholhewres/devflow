//! One reviewer's turn, headless, on whichever agent CLI the person set up —
//! Claude Code, Codex, Cursor, Gemini or OpenCode — under its own sign-in and
//! subscription, read only, and answered as text.
//!
//! Each CLI is asked the way its print mode takes a prompt and says what it
//! wrote; the review's packet is in the prompt, and what the review is about
//! is in the environment, never in a shell line: nothing here runs a shell.

use std::io::{Read, Write};
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::runner::descendants::{started, Tree};

/// One agent CLI a reviewer runs on headless: how it is started, how its
/// print mode takes a prompt, and how its answer is read.
pub trait ReviewAgent: Sync {
    /// The name devflow.yaml uses.
    fn id(&self) -> &'static str;
    /// The program to run.
    fn program(&self) -> &'static str;
    /// The arguments after the program.
    fn argv(&self, model: Option<&str>, prompt: &str) -> Vec<String>;
    /// Whether the prompt goes on stdin rather than in the arguments.
    fn on_stdin(&self) -> bool;
    /// The text it answered.
    fn answer_of(&self, stdout: &str) -> Result<String, String>;
    /// Whether a failed run's output says it is not signed in.
    fn signed_out(&self, said: &str) -> bool {
        signed_out(said)
    }
    /// The tokens it spent, when its output says.
    fn tokens_of(&self, _stdout: &str) -> Option<Tokens> {
        None
    }
    /// Why its answer rests on no file it read, when its output says so.
    fn unread(&self, _stdout: &str) -> Option<String> {
        None
    }
}

/// The agent CLIs a review runs on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cli {
    Claude,
    Codex,
    Cursor,
    Gemini,
    OpenCode,
}

impl Cli {
    pub const ALL: [Cli; 5] = [
        Cli::Claude,
        Cli::Codex,
        Cli::Cursor,
        Cli::Gemini,
        Cli::OpenCode,
    ];

    /// By the name devflow.yaml and the agents' list use.
    pub fn of(name: &str) -> Option<Cli> {
        Cli::ALL.into_iter().find(|cli| cli.id() == name)
    }

    pub fn id(self) -> &'static str {
        match self {
            Cli::Claude => "claude",
            Cli::Codex => "codex",
            Cli::Cursor => "cursor",
            Cli::Gemini => "gemini",
            Cli::OpenCode => "opencode",
        }
    }

    /// The program to run.
    pub fn program(self) -> &'static str {
        match self {
            Cli::Cursor => "cursor-agent",
            other => other.id(),
        }
    }
}

impl ReviewAgent for Cli {
    fn id(&self) -> &'static str {
        Cli::id(*self)
    }

    fn program(&self) -> &'static str {
        Cli::program(*self)
    }

    fn argv(&self, model: Option<&str>, prompt: &str) -> Vec<String> {
        argv(*self, model, prompt)
    }

    fn on_stdin(&self) -> bool {
        on_stdin(*self)
    }

    fn answer_of(&self, stdout: &str) -> Result<String, String> {
        answer_of(*self, stdout)
    }

    fn tokens_of(&self, stdout: &str) -> Option<Tokens> {
        tokens_of(*self, stdout)
    }

    fn unread(&self, stdout: &str) -> Option<String> {
        unread(*self, stdout)
    }
}

/// Set on every reader devflow starts: a reviewer, an attacker, a checker.
/// devflow's own hooks say nothing to a session that has it, whose last
/// message is the answer devflow reads.
pub const READER_ENV: &str = "DEVFLOW_READER";

/// Whether this process was started by a reader's session.
pub fn in_a_reader() -> bool {
    std::env::var_os(READER_ENV).is_some_and(|set| set == "1")
}

/// What one review is run with.
pub struct Review<'a> {
    pub agent: &'a dyn ReviewAgent,
    /// [`ReviewAgent::program`], or another build of the same CLI.
    pub program: &'a str,
    pub prompt: &'a str,
    pub cwd: &'a Path,
    pub model: Option<&'a str>,
    /// What the review is about, as variables.
    pub env: &'a [(String, String)],
    pub deadline: Duration,
}

/// What a reviewer wrote, its time, and its tokens when its CLI says. No
/// dollar figure a CLI prints is read: devflow measures by time and tokens.
#[derive(Debug, Clone, PartialEq)]
pub struct Reviewed {
    pub text: String,
    pub duration_ms: u64,
    pub tokens: Option<Tokens>,
    /// Why the answer rests on no file read, when its CLI's output says so.
    pub unread: Option<String>,
}

/// The tokens one turn spent, as its CLI counts them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct Tokens {
    pub input: u64,
    pub output: u64,
    pub cache_read: u64,
    pub cache_write: u64,
}

impl Tokens {
    pub fn add(&mut self, other: Tokens) {
        self.input += other.input;
        self.output += other.output;
        self.cache_read += other.cache_read;
        self.cache_write += other.cache_write;
    }

    pub fn of(value: &Value) -> Option<Tokens> {
        let count = |key: &str| value.get(key).and_then(Value::as_u64).unwrap_or(0);
        value.is_object().then(|| Tokens {
            input: count("input"),
            output: count("output"),
            cache_read: count("cache_read"),
            cache_write: count("cache_write"),
        })
    }
}

/// The tokens Claude Code's or Cursor's result object, or Codex's last
/// `turn.completed`, counts in `usage`.
pub fn tokens_of(cli: Cli, stdout: &str) -> Option<Tokens> {
    if cli == Cli::Codex {
        let events = codex_events(stdout)?;
        let usage = of_type(&events, "turn.completed").last()?.get("usage")?;
        let count = |key: &str| usage.get(key).and_then(Value::as_u64).unwrap_or(0);
        // Codex counts what it read from its cache in its input too.
        let (cached, written) = (
            count("cached_input_tokens"),
            count("cache_write_input_tokens"),
        );
        return Some(Tokens {
            input: count("input_tokens").saturating_sub(cached + written),
            output: count("output_tokens"),
            cache_read: cached,
            cache_write: written,
        });
    }
    if !matches!(cli, Cli::Claude | Cli::Cursor) {
        return None;
    }
    let printed = serde_json::from_str(stdout.trim()).ok().map(last_result)?;
    let usage = printed.get("usage").filter(|usage| usage.is_object())?;
    let count = |key: &str| usage.get(key).and_then(Value::as_u64).unwrap_or(0);
    Some(Tokens {
        input: count("input_tokens"),
        output: count("output_tokens"),
        cache_read: count("cache_read_input_tokens"),
        cache_write: count("cache_creation_input_tokens"),
    })
}

/// Why a reviewer gave no answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unreviewed {
    /// The CLI is not installed, or not on PATH.
    Missing,
    /// It ran and said it is not signed in.
    SignedOut(String),
    Failed(String),
    TimedOut,
}

/// Why a turn that ran out of its time gave no answer.
pub const TIMED_OUT: &str = "gave no answer in the time the review had";

impl Unreviewed {
    pub fn reason(&self) -> String {
        match self {
            Unreviewed::Missing => "not installed".to_owned(),
            Unreviewed::SignedOut(said) => format!("not signed in: {said}"),
            Unreviewed::Failed(why) => why.clone(),
            Unreviewed::TimedOut => TIMED_OUT.to_owned(),
        }
    }
}

/// The only tools a Claude Code reader has: it reads, and runs nothing.
/// `--tools` makes no other tool available, whatever the person's settings
/// allow; `--allowedTools` alone only adds allow rules to theirs.
pub const CLAUDE_READS: [&str; 3] = ["Read", "Grep", "Glob"];

/// Whether `cli` can be held to reading as a headless reader, or why not.
/// Anything that executes belongs to the attack's sandbox, never a reader.
pub fn read_only(cli: Cli) -> Result<(), String> {
    match cli {
        Cli::OpenCode => Err(
            "opencode has no mode its runner can hold to reading, so it is not a headless reader: use claude, codex, cursor or gemini"
                .to_owned(),
        ),
        _ => Ok(()),
    }
}

/// The most turns a Claude Code reviewer takes: generous for reading a diff,
/// a stop for one wandering the repository at the person's cost.
pub const CLAUDE_TURNS: u32 = 60;

/// The arguments after the program. A CLI that reads its prompt from stdin
/// gets none of it here; the others get it last.
pub fn argv(cli: Cli, model: Option<&str>, prompt: &str) -> Vec<String> {
    let mut argv: Vec<String> = match cli {
        Cli::Claude => vec!["-p".into(), "--output-format".into(), "json".into()],
        // Codex's read-only sandbox: what it runs writes nothing and reaches
        // no network.
        Cli::Codex => vec![
            "exec".into(),
            "--sandbox".into(),
            "read-only".into(),
            "--color".into(),
            "never".into(),
            "--json".into(),
        ],
        // Cursor's ask mode answers and runs nothing.
        Cli::Cursor => vec![
            "-p".into(),
            "--output-format".into(),
            "json".into(),
            "--mode".into(),
            "ask".into(),
        ],
        // Gemini's plan mode is its read-only one.
        Cli::Gemini => vec![
            "--output-format".into(),
            "json".into(),
            "--approval-mode".into(),
            "plan".into(),
        ],
        // OpenCode's `plan` agent may read and edits nothing.
        Cli::OpenCode => vec!["run".into(), "--agent".into(), "plan".into()],
    };
    if let Some(model) = model {
        argv.push("--model".into());
        argv.push(model.to_owned());
    }
    match cli {
        Cli::Claude => {
            // None of the person's MCP servers: a reviewer reads files and git.
            argv.push("--strict-mcp-config".into());
            argv.push("--max-turns".into());
            argv.push(CLAUDE_TURNS.to_string());
            argv.push("--tools".into());
            argv.push(CLAUDE_READS.join(","));
            argv.push("--allowedTools".into());
            argv.extend(CLAUDE_READS.iter().map(|tool| (*tool).to_owned()));
        }
        // `-`: the prompt is on stdin.
        Cli::Codex => argv.push("-".into()),
        Cli::Cursor => argv.push(prompt.to_owned()),
        Cli::Gemini => {
            argv.push("-p".into());
            argv.push(prompt.to_owned());
        }
        Cli::OpenCode => {
            argv.push("--".into());
            argv.push(prompt.to_owned());
        }
    }
    argv
}

/// Whether the prompt goes on stdin rather than in the arguments.
pub fn on_stdin(cli: Cli) -> bool {
    matches!(cli, Cli::Claude | Cli::Codex)
}

/// The text a CLI answered: Claude Code and Cursor print a result object,
/// Gemini a response object, Codex its events ([`codex_answer`]), OpenCode
/// its last message as it is. Output in none of these shapes is taken as the text. A dollar figure
/// it prints beside the text is never read.
pub fn answer_of(cli: Cli, stdout: &str) -> Result<String, String> {
    if let Some(events) = codex_events(stdout).filter(|_| cli == Cli::Codex) {
        return codex_answer(&events);
    }
    let printed: Option<Value> = serde_json::from_str(stdout.trim()).ok().map(last_result);
    let Some(printed) = printed.filter(|_| !matches!(cli, Cli::Codex | Cli::OpenCode)) else {
        return Ok(stdout.to_owned());
    };
    if printed.is_null() {
        return Err("its CLI printed no result".to_owned());
    }
    let field = if cli == Cli::Gemini {
        "response"
    } else {
        "result"
    };
    if printed.get("subtype").and_then(Value::as_str) == Some("error_max_turns") {
        return Err(format!(
            "it used its {CLAUDE_TURNS} turns without answering"
        ));
    }
    if printed.get("is_error").and_then(Value::as_bool) == Some(true) {
        let said = printed.get(field).and_then(Value::as_str).unwrap_or("");
        return Err(format!("its CLI reported an error: {}", first_line(said)));
    }
    if let Some(error) = printed.get("error").filter(|error| !error.is_null()) {
        let said = error
            .get("message")
            .and_then(Value::as_str)
            .map_or_else(|| error.to_string(), str::to_owned);
        return Err(format!("its CLI reported an error: {}", first_line(&said)));
    }
    Ok(printed
        .get(field)
        .and_then(Value::as_str)
        .map_or_else(|| stdout.to_owned(), str::to_owned))
}

/// The events `codex exec --json` prints, one a line; `None` when the output
/// is not that.
fn codex_events(stdout: &str) -> Option<Vec<Value>> {
    let events: Vec<Value> = stdout
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect();
    of_type(&events, "thread.started").next()?;
    Some(events)
}

fn of_type<'a>(events: &'a [Value], kind: &'a str) -> impl Iterator<Item = &'a Value> {
    events
        .iter()
        .filter(move |event| event.get("type").and_then(Value::as_str) == Some(kind))
}

/// The finished items of one kind among Codex's events.
fn items<'a>(events: &'a [Value], kind: &'a str) -> impl Iterator<Item = &'a Value> {
    of_type(events, "item.completed")
        .filter_map(|event| event.get("item"))
        .filter(move |item| item.get("type").and_then(Value::as_str) == Some(kind))
}

/// Codex's last message, or why its turn failed.
fn codex_answer(events: &[Value]) -> Result<String, String> {
    if let Some(failed) = of_type(events, "turn.failed").last() {
        let said = failed["error"]["message"].as_str().unwrap_or("");
        return Err(format!("its CLI reported an error: {}", first_line(said)));
    }
    items(events, "agent_message")
        .last()
        .and_then(|item| item["text"].as_str())
        .map(str::to_owned)
        .ok_or_else(|| "its CLI printed no answer".to_owned())
}

/// Codex reads files only by running commands, and answers all the same when
/// its sandbox cannot start: a turn in which none worked read nothing. Some
/// of those failures leave no event at all.
fn unread(cli: Cli, stdout: &str) -> Option<String> {
    let events = codex_events(stdout).filter(|_| cli == Cli::Codex)?;
    let mut ran = 0;
    let mut said = String::new();
    for command in items(&events, "command_execution") {
        if command["exit_code"] == 0 {
            return None;
        }
        ran += 1;
        if said.is_empty() {
            said = first_line(command["aggregated_output"].as_str().unwrap_or(""));
        }
    }
    let why = match (ran, said.as_str()) {
        (0, _) => "it ran no command, as when its sandbox cannot start".to_owned(),
        (_, "") => format!("none of the {ran} commands it ran worked"),
        (_, said) => format!("none of the {ran} commands it ran worked: {said}"),
    };
    Some(format!("read no file: {why}"))
}

/// The result object of what a CLI printed. With `"verbose": true` in the
/// person's settings, Claude Code prints every event of the run as an array
/// instead of the result alone: the result is its last `type: result`.
fn last_result(printed: Value) -> Value {
    match printed {
        Value::Array(events) => events
            .into_iter()
            .rev()
            .find(|event| event.get("type").and_then(Value::as_str) == Some("result"))
            .unwrap_or(Value::Null),
        printed => printed,
    }
}

/// What the CLIs say when nobody is signed in to them.
const SIGNED_OUT: [&str; 9] = [
    "not logged in",
    "please log in",
    "please login",
    "login required",
    "not authenticated",
    "unauthenticated",
    "invalid api key",
    "/login",
    "run `codex login`",
];

/// Whether a failed run's output says the CLI is not signed in.
pub fn signed_out(said: &str) -> bool {
    let said = said.to_lowercase();
    SIGNED_OUT.iter().any(|words| said.contains(words))
}

fn first_line(text: &str) -> String {
    let line = text
        .lines()
        .find(|line| !line.trim().is_empty())
        .unwrap_or("");
    line.chars().take(200).collect()
}

/// The most of a reviewer's output read. Codex's events hold what each of its
/// commands printed, before the answer.
const MOST_OUTPUT: u64 = 64 * 1024 * 1024;

fn drained(from: Option<impl Read + Send + 'static>) -> std::thread::JoinHandle<String> {
    std::thread::spawn(move || {
        let mut text = String::new();
        if let Some(from) = from {
            let _ = from.take(MOST_OUTPUT).read_to_string(&mut text);
        }
        text
    })
}

/// How often a running review is looked at.
const EVERY: Duration = Duration::from_millis(100);

fn waited(tree: &mut Tree, deadline: Instant) -> Option<std::process::ExitStatus> {
    loop {
        match tree.child.try_wait() {
            Ok(Some(status)) => return Some(status),
            Ok(None) if Instant::now() < deadline && !crate::call::cancelled() => {
                std::thread::sleep(EVERY)
            }
            _ => {
                // The CLI and everything it started: a timed-out reader left
                // running would go on spending beside the one asked again.
                tree.end();
                let _ = tree.child.wait();
                return None;
            }
        }
    }
}

/// Runs one review to its answer, or says why there is none. Stopped at
/// its deadline: a reviewer that hangs costs the review one reviewer.
pub fn review(asked: &Review<'_>) -> Result<Reviewed, Unreviewed> {
    let began = Instant::now();
    let agent = asked.agent;
    if let Some(cli) = Cli::of(agent.id()) {
        read_only(cli).map_err(Unreviewed::Failed)?;
    }
    // A command line there holds 32 thousand characters, and a `.cmd` no
    // line break: a prompt in it would be cut or refused.
    if cfg!(windows) && !agent.on_stdin() {
        return Err(Unreviewed::Failed(format!(
            "{} takes its prompt as an argument, which does not run on Windows yet: name claude or \
             codex",
            agent.id()
        )));
    }
    let mut command = crate::env::command(asked.program);
    command
        .args(agent.argv(asked.model, asked.prompt))
        .current_dir(asked.cwd)
        .envs(asked.env.iter().map(|(key, value)| (key, value)))
        .env(READER_ENV, "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // Held together, so a timeout ends all it started.
    let mut tree = started(&mut command).map_err(|err| match err.kind() {
        std::io::ErrorKind::NotFound => Unreviewed::Missing,
        _ => Unreviewed::Failed(format!("could not start: {err}")),
    })?;
    let stdin = tree.child.stdin.take();
    let prompt = agent.on_stdin().then(|| asked.prompt.to_owned());
    // Its own thread: a prompt past the pipe's buffer would block until the
    // CLI reads it, and the CLI may read it only after we read its output.
    let writing = std::thread::spawn(move || {
        if let (Some(mut stdin), Some(prompt)) = (stdin, prompt) {
            let _ = stdin.write_all(prompt.as_bytes());
        }
    });
    let stdout = drained(tree.child.stdout.take());
    let stderr = drained(tree.child.stderr.take());
    let Some(status) = waited(&mut tree, began + asked.deadline) else {
        return Err(Unreviewed::TimedOut);
    };
    let _ = writing.join();
    let stdout = stdout.join().unwrap_or_default();
    let stderr = stderr.join().unwrap_or_default();
    let duration_ms = began.elapsed().as_millis() as u64;
    if !status.success() {
        // Events quote the files read, which may hold a sign-in's words.
        let said = match codex_events(&stdout) {
            Some(events) => format!(
                "{stderr}\n{}",
                codex_answer(&events).err().unwrap_or_default()
            ),
            None => format!("{stderr}\n{stdout}"),
        };
        if agent.signed_out(&said) {
            return Err(Unreviewed::SignedOut(first_line(&said)));
        }
        // A result object says why in its own field; the object itself is
        // never quoted, nor what it says the turn cost.
        let why = agent.answer_of(&stdout).err().unwrap_or_else(|| {
            let printed = serde_json::from_str::<Value>(stdout.trim()).is_ok();
            first_line(if printed { &stderr } else { &said })
        });
        return Err(Unreviewed::Failed(format!("ended with {status}: {why}")));
    }
    let text = agent.answer_of(&stdout).map_err(|why| {
        if agent.signed_out(&why) {
            Unreviewed::SignedOut(why)
        } else {
            Unreviewed::Failed(why)
        }
    })?;
    Ok(Reviewed {
        text,
        duration_ms,
        tokens: agent.tokens_of(&stdout),
        unread: agent.unread(&stdout),
    })
}

#[cfg(test)]
#[path = "agents_tests.rs"]
pub(crate) mod tests;
