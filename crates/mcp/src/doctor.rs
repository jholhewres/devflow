//! `devflow doctor`: what this machine and this project need for devflow,
//! each said ok or not with what to do.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{ExitCode, Stdio};
use std::time::{Duration, Instant};

use devflow_engine::folder::State;
use devflow_engine::Ask;

use crate::consent::Consent;
use crate::credentials;
use crate::decisions::settings::Settings;
use crate::project::Project;
use crate::register::{self, Machine, UserServer};

/// One finding: whether it is fine, and what it says.
pub struct Said {
    pub ok: bool,
    /// Not fine, but nothing devflow needs.
    pub optional: bool,
    pub what: String,
}

fn ok(what: impl Into<String>) -> Said {
    Said {
        ok: true,
        optional: false,
        what: what.into(),
    }
}

fn bad(what: impl Into<String>) -> Said {
    Said {
        ok: false,
        optional: false,
        what: what.into(),
    }
}

fn maybe(what: impl Into<String>) -> Said {
    Said {
        ok: false,
        optional: true,
        what: what.into(),
    }
}

/// Every finding, in the order a person fixes them. `session` is the command
/// line of each process this one runs under, nearest first: a Claude Code
/// session's among them says which plugins it loads.
pub fn findings(
    root: &Path,
    machine: &Machine,
    consent: &Consent,
    bin: &str,
    session: &[Vec<String>],
) -> Vec<Said> {
    // Which devflow speaks, before anything it says.
    let mut said = vec![ok(format!("devflow {}", env!("CARGO_PKG_VERSION")))];
    match register::on_path(register::NAME) {
        Some(found) => said.push(ok(format!("devflow is on PATH at {}", found.display()))),
        None => said.push(bad(
            "devflow is not on PATH: add its folder (the installer puts it in ~/.local/bin) to your PATH",
        )),
    }
    if register::on_path("git").is_some() {
        said.push(ok("git is installed"));
    } else {
        said.push(bad(
            "git is not installed: reviews and the gate read the repository with it",
        ));
    }
    let found: Vec<register::Tool> = register::ALL
        .into_iter()
        .filter(|tool| machine.found(*tool))
        .collect();
    if found.is_empty() {
        said.push(bad(
            "no agent CLI or IDE found: install one, then `devflow register`",
        ));
    }
    let registered: Vec<(register::Tool, bool)> = found
        .iter()
        .map(|tool| (*tool, register::registered(*tool, bin, machine)))
        .collect();
    // One tool is enough; the others are the person's to want.
    let any = registered.iter().any(|(_, yes)| *yes);
    let server = register::user_server(&machine.claude);
    let codex_broken = register::codex_config_broken(machine);
    for (tool, yes) in registered {
        let what = match (tool, &server) {
            (register::Tool::Claude, UserServer::Missing) => format!(
                "claude: devflow's server is not in your user config, so a session has it only \
                 through the devflow plugin, and one that loads another plugin named devflow \
                 (`claude --plugin-dir`, as devpit starts its sessions) has no devflow tools: \
                 `{CLAUDE_FIX}` puts it there, and the plugin's copy steps aside"
            ),
            (register::Tool::Claude, UserServer::Other(runs)) => format!(
                "claude: your user config's devflow server runs `{runs}`, not `devflow mcp`, so \
                 Claude Code keeps it beside the plugin's and each devflow tool shows twice: \
                 `{CLAUDE_FIX}` sets it to `devflow mcp`"
            ),
            (register::Tool::Codex, _) if codex_broken.is_some() => {
                format!("codex: {}", codex_broken.clone().unwrap_or_default())
            }
            _ => format!(
                "{}: devflow is not registered: `devflow register --tools={}`",
                tool.id(),
                tool.id()
            ),
        };
        // The gate holds the end of a turn only through the tool's own hook.
        match register::hook_installed(tool, bin, machine) {
            Some(true) if tool == register::Tool::Codex => said.push(ok(
                "codex: devflow's gate hook is in its hooks.json; Codex runs it once you trust it in its /hooks",
            )),
            Some(true) => said.push(ok(format!("{}: devflow's gate hook is installed", tool.id()))),
            Some(false) => said.push(maybe(format!(
                "{}: devflow's gate hook is not installed, so a turn can end while the gate fails: `devflow register --tools={}`",
                tool.id(),
                tool.id()
            ))),
            None => {}
        }
        said.push(match (yes, any) {
            (true, _) if tool == register::Tool::Claude => ok(
                "claude: devflow is registered, its server in your user config, so every \
                 session has it",
            ),
            (true, _) => ok(format!("{}: devflow is registered", tool.id())),
            (false, true) => maybe(what),
            (false, false) => bad(what),
        });
    }
    if let Some(plugin) = shadowing(session) {
        said.push(match server {
            UserServer::Same => ok(format!(
                "this Claude Code session loads {}, another plugin named devflow, which hides \
                 the devflow plugin; devflow's server reaches it from your user config (a \
                 session started before it was put there needs starting again)",
                plugin.display()
            )),
            _ => bad(format!(
                "this Claude Code session loads {}, another plugin named devflow, which hides \
                 the devflow plugin: no devflow server here, so no `attack` and no \
                 devflow-attack skill: `{CLAUDE_FIX}`, then start the session again",
                plugin.display()
            )),
        });
    }
    let path = std::env::var_os("PATH").unwrap_or_default();
    let reviewers: Vec<&str> = devflow_engine::agents::Cli::ALL
        .iter()
        .filter(|cli| devflow_engine::env::found_on(&path, cli.program().as_ref()).is_some())
        .map(|cli| cli.id())
        .collect();
    if reviewers.is_empty() {
        said.push(maybe(
            "no reviewer CLI (claude, codex, cursor-agent, gemini, opencode): the session reviews each persona itself",
        ));
    } else {
        said.push(ok(format!(
            "reviewers can run headless on: {}",
            reviewers.join(", ")
        )));
    }
    let codex = devflow_engine::env::found_on(&path, "codex".as_ref());
    said.extend(codex.and_then(|codex| codex_sandbox(&codex)));
    if register::on_path("gh").is_some() {
        said.push(ok("gh is installed, for pull request reviews"));
    } else {
        said.push(maybe(
            "gh is not installed: reviewing and publishing a pull request need it",
        ));
    }
    if let Some(state) = devflow_engine::home::state_dir() {
        said.extend(update_lock(&state.join(crate::update::LOCK)));
    }
    said.extend(project(root, consent));
    said.extend(decisions(root));
    said
}

/// How long Codex may take to run `true` in its sandbox.
const CODEX_WAIT: Duration = Duration::from_secs(10);

/// Whether Codex's own sandbox opens here, asked by running `true` in it, no
/// model called: a Codex reader reads files only by commands run in it, so
/// where it cannot open every such turn is spent for nothing. `None` when it
/// opens, or when this Codex cannot be asked.
fn codex_sandbox(codex: &Path) -> Option<Said> {
    let mut command = devflow_engine::env::command(codex);
    command
        .args(["sandbox", "--", "true"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut tree = devflow_engine::runner::descendants::started(&mut command).ok()?;
    let until = Instant::now() + CODEX_WAIT;
    let ended = loop {
        match tree.child.try_wait() {
            Ok(Some(ended)) => break ended,
            Ok(None) if Instant::now() < until => std::thread::sleep(Duration::from_millis(20)),
            _ => {
                tree.end();
                return None;
            }
        }
    };
    // 2 is how it refuses arguments it does not know.
    if ended.success() || ended.code().is_none_or(|code| code == 2) {
        return None;
    }
    let mut printed = String::new();
    let _ = tree
        .child
        .stderr
        .take()?
        .take(4096)
        .read_to_string(&mut printed);
    let why: String = printed
        .lines()
        .find(|line| !line.trim().is_empty())?
        .chars()
        .filter(|ch| !ch.is_control())
        .take(200)
        .collect();
    Some(maybe(format!(
        "codex: its own sandbox does not open here ({}), so a Codex reviewer or attacker reads \
         no file and its turn is spent for nothing: name another agent in devflow.yaml until \
         `codex sandbox -- true` works",
        why.trim()
    )))
}

/// devflow's update lock, when one is there: held by an update running now,
/// or left by one that stopped, which the next update takes over.
fn update_lock(lock: &Path) -> Option<Said> {
    if !lock.exists() {
        return None;
    }
    Some(if crate::update::left_behind(lock) {
        maybe(format!(
            "{} was left by an update that stopped: the next `devflow update` takes it over",
            lock.display()
        ))
    } else {
        ok(format!("an update is running now ({})", lock.display()))
    })
}

/// The one command that puts devflow's server where every Claude Code
/// session finds it.
pub const CLAUDE_FIX: &str = "devflow register --tools=claude";

/// The plugin a Claude Code session in `session` loads with `--plugin-dir`
/// that is named devflow but serves no devflow MCP server: it hides the
/// devflow plugin, whose server and skills the session then lacks. A
/// checkout of devflow loaded that way serves its server, and hides nothing.
pub fn shadowing(session: &[Vec<String>]) -> Option<PathBuf> {
    session
        .iter()
        .flat_map(|argv| plugin_dirs(argv))
        .find(|dir| hides_devflow(dir))
}

/// The folders a command line names with `--plugin-dir`, either way of
/// writing it.
fn plugin_dirs(argv: &[String]) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut words = argv.iter();
    while let Some(word) = words.next() {
        if let Some(dir) = word.strip_prefix("--plugin-dir=") {
            dirs.push(PathBuf::from(dir));
        } else if word == "--plugin-dir" {
            dirs.extend(words.next().map(PathBuf::from));
        }
    }
    dirs
}

fn hides_devflow(dir: &Path) -> bool {
    let json = |file: PathBuf| -> Option<serde_json::Value> {
        serde_json::from_str(&std::fs::read_to_string(file).ok()?).ok()
    };
    let Some(manifest) = json(dir.join(".claude-plugin/plugin.json")) else {
        return false;
    };
    if manifest.get("name").and_then(serde_json::Value::as_str) != Some(register::NAME) {
        return false;
    }
    let in_manifest = manifest
        .get("mcpServers")
        .and_then(|servers| servers.get(register::NAME))
        .is_some();
    let in_file = json(dir.join(".mcp.json")).is_some_and(|file| {
        file.get("mcpServers")
            .unwrap_or(&file)
            .get(register::NAME)
            .is_some()
    });
    !in_manifest && !in_file
}

/// The most processes walked up from this one.
#[cfg(unix)]
const MOST_ANCESTORS: usize = 32;

/// The command line of each process this one runs under, nearest first.
#[cfg(unix)]
pub fn ancestors() -> Vec<Vec<String>> {
    let mut lines = Vec::new();
    let mut pid = std::os::unix::process::parent_id();
    while pid > 1 && lines.len() < MOST_ANCESTORS {
        let Some((argv, parent)) = process(pid) else {
            break;
        };
        lines.push(argv);
        pid = parent;
    }
    lines
}

#[cfg(not(unix))]
pub fn ancestors() -> Vec<Vec<String>> {
    Vec::new()
}

/// A process's command line and its parent.
#[cfg(target_os = "linux")]
fn process(pid: u32) -> Option<(Vec<String>, u32)> {
    let raw = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let argv = raw
        .split(|byte| *byte == 0)
        .filter(|word| !word.is_empty())
        .map(|word| String::from_utf8_lossy(word).into_owned())
        .collect();
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let parent = status
        .lines()
        .find_map(|line| line.strip_prefix("PPid:"))?
        .trim()
        .parse()
        .ok()?;
    Some((argv, parent))
}

/// A process's command line, split on spaces, and its parent.
#[cfg(all(unix, not(target_os = "linux")))]
fn process(pid: u32) -> Option<(Vec<String>, u32)> {
    let said = register::asked_within(
        &[
            "ps",
            "-o",
            "ppid=",
            "-o",
            "command=",
            "-p",
            &pid.to_string(),
        ],
        std::time::Duration::from_secs(5),
    )?;
    let (parent, command) = said.trim().split_once(char::is_whitespace)?;
    Some((
        command.split_whitespace().map(str::to_owned).collect(),
        parent.trim().parse().ok()?,
    ))
}

fn project(root: &Path, consent: &Consent) -> Vec<Said> {
    let project = Project::at(root);
    let mut said = Vec::new();
    let layout = project.layout();
    match project.read() {
        State::Missing => {
            said.push(maybe(format!(
                "{}: no devflow.yaml: `devflow setup` makes one",
                project.root.display()
            )));
            return said;
        }
        State::Invalid(_, invalid) => {
            said.push(bad(format!("{} is invalid: {invalid}", layout.file)));
            return said;
        }
        State::Valid(text, config) => {
            said.push(ok(format!("{} reads", layout.file)));
            if layout.dir == devflow_engine::folder::LEGACY {
                said.push(ok("the project is on devpit's layout, read where it is"));
            }
            said.push(switch(&project, &config, consent));
            said.extend(consented(&project.root, consent));
            // A field it leaves out, an older devflow's budget among them.
            let unread = devflow_engine::config::unread(&text);
            if let Some(note) = crate::flow::setup::unread_note(&unread) {
                said.push(maybe(format!("{}: {note}", layout.file)));
            }
            let path = std::env::var_os("PATH").unwrap_or_default();
            if config.stages_on().contains(&"attack") {
                let config = crate::flow::attack::on_server(&config, consent, &project.root);
                said.push(sandbox(&project.root, &config.stages.attack, &path));
                let here = devflow_engine::sandbox::attacks_here().is_ok();
                if here && !test_set(&config.stages.attack) {
                    said.push(maybe(format!(
                        "stages.attack.test is not set, the command that runs one exploit: the \
                         session runs each exploit itself. `{}` sets it as the project runs its \
                         tests, and `{PROVE}` then proves it and the sandbox",
                        crate::flow::setup::SWITCH_ON
                    )));
                }
                said.extend(env_errors(&project, config.stages.attack.test.as_deref()));
            }
            for check in config.stages.execution.every_check() {
                match devflow_engine::available::why_not(&project.root, &path, &check.run) {
                    None => said.push(ok(format!("check `{}` can run", check.name))),
                    Some(why) => said.push(bad(format!("check `{}`: {why}", check.name))),
                }
            }
            if config.decisions.use_ && credentials::source().is_none() {
                said.push(bad(
                    "devflow.yaml uses Decisions but no key is set: `devflow jev setup`",
                ));
            }
        }
    }
    let ignore = project.root.join(layout.dir).join(".gitignore");
    let ignored = std::fs::read_to_string(&ignore)
        .is_ok_and(|text| text.lines().any(|line| line.trim() == "runs/"));
    if ignored {
        said.push(ok("runs are kept out of git"));
    } else {
        said.push(bad(format!(
            "{} does not ignore runs/: add the line, or run `devflow setup` again",
            ignore.display()
        )));
    }
    said
}

/// Whether devflow is on here: the file's `enabled` and the person's own
/// switch for the project, kept on this machine; when not, how the person
/// switches it on.
fn switch(project: &Project, config: &devflow_engine::config::Config, consent: &Consent) -> Said {
    let file = project.layout().file;
    let how = format!(
        "`{}` in a terminal switches it on and readies the attack with one yes; an MCP client \
         that can ask (elicitation) asks you when its `setup` or `attack` tool needs it (`{}` \
         and `devflow config set enabled true` switch it on too)",
        crate::flow::setup::SWITCH_ON,
        crate::ready::COMMAND
    );
    match (config.enabled, consent.made(&project.root, Ask::Enable)) {
        (true, true) => ok(match consent.made_where(&project.root, Ask::Enable) {
            Some(crate::consent::Made::Main(main)) => format!(
                "devflow is on here: this worktree takes the switch of its repository's main \
                 checkout, {}",
                main.display()
            ),
            _ => "devflow is on here".to_owned(),
        }),
        (true, false) => bad(format!(
            "devflow is not on here: {file} says `enabled: true` (devpit's switch, or the \
             file's), but devflow's own switch for this project is kept on this machine, and it \
             is off: {how}"
        )),
        (false, _) => bad(format!(
            "devflow is not on here: {file} says `enabled: false`: {how}"
        )),
    }
}

/// The person's yeses kept for the project, how and when each came, and the
/// parts of the attack's question that are not asked again: why a session
/// is not asked what it was asked before.
fn consented(root: &Path, consent: &Consent) -> Vec<Said> {
    let mut said = Vec::new();
    let given: Vec<String> = consent
        .given(root)
        .iter()
        .map(|one| {
            let how = match one.how {
                crate::consent::How::Terminal => "on a terminal",
                crate::consent::How::Elicitation => "to the client's question",
                crate::consent::How::Agent => "by an agent at the person's request (--yes)",
                crate::consent::How::Unknown => "in a way this version does not know",
            };
            format!("{} {how} at {} (for {})", one.what, one.at, one.asked_for)
        })
        .collect();
    if !given.is_empty() {
        said.push(ok(format!("the person's yeses here: {}", given.join("; "))));
    }
    let mut parts: Vec<&str> = Vec::new();
    for part in consent.answered(root) {
        let part = if part.starts_with("targets:") {
            "targets"
        } else {
            match part.as_str() {
                "test" => "test",
                "image" => "image",
                _ => continue,
            }
        };
        if !parts.contains(&part) {
            parts.push(part);
        }
    }
    if !parts.is_empty() {
        said.push(ok(format!(
            "the attack's question does not ask again for: {} (`{}` asks it all again, on a terminal)",
            parts.join(", "),
            crate::ready::COMMAND
        )));
    }
    said
}

/// Whether the newest attack's exploits stopped on one same error of their
/// environment or build, several of them: then `stages.attack.test` (`set`)
/// most likely lacks what the project's own tests use, such as Go build
/// tags. The command detected from the project's Makefile or CI is said
/// when it differs from the one set.
fn env_errors(project: &Project, set: Option<&str>) -> Option<Said> {
    let ledger = devflow_engine::attack_metrics::ledger(&project.runs().home);
    // The newest by its run's stamp: a run kept again goes last in the ledger.
    let newest = ledger
        .iter()
        .max_by(|one, other| one["run"].as_str().cmp(&other["run"].as_str()))?;
    let count = newest["metrics"]["env_repeated"]
        .as_u64()
        .unwrap_or_default();
    let held = newest["metrics"]["env_held"].as_u64().unwrap_or_default();
    if count < devflow_engine::attack::ENV_ERRORS_SAID as u64 && held == 0 {
        return None;
    }
    let root = project.root.as_path();
    let detected = devflow_engine::detect::detected(root, crate::flow::setup::machine(root));
    let fix = match devflow_engine::detect::exploit_test_at(root, &detected) {
        Some(found) if Some(found.command.as_str()) != set => format!(
            "set it as the project runs its tests: `devflow config set stages.attack.test '{}'` \
             (as {} runs them)",
            found.command, found.source
        ),
        _ => "set it as the project runs its tests (`devflow config set stages.attack.test \
              '<command>'`), or run each exploit in the session and send `verified`"
            .to_owned(),
    };
    let stopped = if count >= devflow_engine::attack::ENV_ERRORS_SAID as u64 {
        format!("{count} exploits failed on one same error of their environment or build")
    } else {
        "exploits failed on their environment or build".to_owned()
    };
    let holding = if held > 0 {
        format!(
            "; {held} that could not run hold the item at the gate (at block_on, or a hole an \
             earlier run confirmed): an attack that could not run is no evidence"
        )
    } else {
        "; below block_on they are a warning to follow up".to_owned()
    };
    Some(maybe(format!(
        "the newest attack (run {} of {}): {stopped}, not on their assertion (env_error){holding}. \
         stages.attack.test most likely lacks what the project's tests use (build tags, as Go's \
         `-tags`, a module, a service); {fix}",
        newest["run"].as_str().unwrap_or("?"),
        newest["item"].as_str().unwrap_or("?"),
    )))
}

/// The command that proves the attack's sandbox and exploit test command
/// with a canary.
pub const PROVE: &str = "devflow doctor --attack";

/// Whether the attack has its exploit test command.
fn test_set(attack: &devflow_engine::config::Attack) -> bool {
    attack
        .test
        .as_deref()
        .is_some_and(|test| !test.trim().is_empty())
}

/// Where the attack's exploits run: the server the person chose, docker here,
/// or bwrap and why not docker; with a command to run them, what proves both.
fn sandbox(root: &Path, attack: &devflow_engine::config::Attack, path: &std::ffi::OsStr) -> Said {
    use devflow_engine::sandbox::{self, Kind};
    match sandbox::chosen(root, attack, false, path) {
        Ok(found) => {
            let mut what = format!("the attack's exploits run in {}", found.word());
            what.push_str(&whose(attack, &found));
            // What 0.6.4 to 0.6.6 set for PHP: that image has no mbstring.
            let php = attack.test.as_deref().is_some_and(|test| {
                test.contains("vendor/bin/phpunit") || test.contains("vendor/bin/pest")
            });
            if found.kind == Kind::Docker && php && found.image.as_deref() == Some("php:8") {
                return maybe(format!(
                    "{what}, in php:8: that image has no mbstring, and PHPUnit and Pest need it: \
                     `devflow config set stages.attack.image composer:2`"
                ));
            }
            if test_set(attack) {
                what.push_str(&format!(
                    "; `{PROVE}` proves it and stages.attack.test with a canary exploit, no \
                     model called"
                ));
            }
            ok(what)
        }
        // No other place stands in for the one the person chose.
        Err(why) if attack.server.is_some() => bad(format!(
            "{why}. No exploit runs until it does: `{SERVER} local` brings them back to this machine"
        )),
        Err(why) => maybe(match sandbox::attacks_here() {
            Err(never) => format!(
                "{never}: a change it is due on stays held here, and no attack counts as approved"
            ),
            Ok(()) => format!(
                "the attack has no sandbox here ({why}): the session runs each exploit itself"
            ),
        }),
    }
}

/// What chooses where the exploits run.
pub const SERVER: &str = "devflow setup --attack --server";

/// Whose choice the sandbox found is: the person's server, over what the
/// project's file says, or docker here when something else stood in for it.
fn whose(
    attack: &devflow_engine::config::Attack,
    found: &devflow_engine::sandbox::Sandbox,
) -> String {
    if found.server.is_some() {
        let over = match attack.sandbox {
            Some(said) => format!(", over `sandbox: {}` of devflow.yaml", said.word()),
            None => String::new(),
        };
        return format!(
            ", the server you chose for this project{over} (`{SERVER} local` comes back to this machine)"
        );
    }
    match &found.note {
        Some(why) => format!(", not docker: {why}"),
        None => String::new(),
    }
}

/// Why the last Decisions call of the project at `root` failed, when its
/// devflow.yaml uses Decisions: read from the log, no call made.
fn failing(root: &Path) -> Option<String> {
    let project = Project::at(root);
    let State::Valid(_, config) = project.read() else {
        return None;
    };
    let standing = crate::flow::jev::standing(&project, &config);
    (standing.state == devflow_engine::jev::DecisionsState::Failing)
        .then_some(standing.reason)
        .flatten()
}

fn decisions(root: &Path) -> Vec<Said> {
    let settings = Settings::of_user();
    let mut said = Vec::new();
    if let Err(why) = settings.checked() {
        said.push(bad(format!(
            "Decisions settings: {why}: `devflow jev setup`"
        )));
    }
    match (credentials::source(), failing(root)) {
        // Not one to fix: every gate runs without Decisions as before.
        (Some(_), Some(why)) => said.push(maybe(crate::flow::jev::cannot_answer(&why))),
        (Some(source), None) => said.push(ok(format!(
            "Decisions: {} at {}, key from {source} (`devflow jev test` checks it)",
            settings.model(),
            settings.base()
        ))),
        (None, _) => said.push(maybe(
            "Decisions is off: no key (`devflow jev setup` to use Jev)",
        )),
    }
    said
}

/// What `devflow doctor --attack` runs its canary with: the attack's own
/// sandbox and exploit test command, at the checkout's HEAD.
struct Trial {
    root: PathBuf,
    head: String,
    command: String,
    sandbox: devflow_engine::sandbox::Sandbox,
}

/// The trial of the project at `root`, the sandbox found on `path`; or,
/// said as the one finding, why no canary runs here and how to have one.
/// An invalid devflow.yaml and a project the person did not switch on are
/// to fix; with no sandbox the session would run the exploits, which is how
/// the attack runs there.
fn trial(root: &Path, consent: &Consent, path: &std::ffi::OsStr) -> Result<Trial, Said> {
    use devflow_engine::canary::Runner;
    devflow_engine::sandbox::attacks_here().map_err(maybe)?;
    let project = Project::at(root);
    let layout = project.layout();
    let config = match project.read() {
        State::Missing => {
            return Err(maybe(format!(
                "{}: no devflow.yaml: `{}` makes one and readies the attack",
                project.root.display(),
                crate::flow::setup::SWITCH_ON
            )))
        }
        State::Invalid(_, invalid) => {
            return Err(bad(format!("{} is invalid: {invalid}", layout.file)))
        }
        State::Valid(_, config) => config,
    };
    // The canary runs the file's own command, in the image the file names:
    // only for a project the person switched on, as an attack does.
    let on = switch(&project, &config, consent);
    if !on.ok {
        return Err(on);
    }
    if !config.stages_on().contains(&"attack") {
        return Err(maybe(format!(
            "the attack stage is off here, so it has no sandbox to prove: `{}` in a terminal \
             switches it on",
            crate::ready::COMMAND
        )));
    }
    let config = crate::flow::attack::on_server(&config, consent, &project.root);
    let attack = &config.stages.attack;
    let Some(command) = attack.test.as_deref().filter(|_| test_set(attack)) else {
        return Err(maybe(format!(
            "stages.attack.test is not set, so the session would run each exploit itself and \
             no canary runs: `{}` sets it as the project runs its tests",
            crate::flow::setup::SWITCH_ON
        )));
    };
    let sandbox =
        devflow_engine::sandbox::chosen(&project.root, attack, false, path).map_err(|why| {
            match &attack.server {
                Some(_) => bad(format!("{why}. No canary runs here instead")),
                None => maybe(format!(
                    "the attack has no sandbox here ({why}): the session would run each exploit \
                 itself, so no canary runs"
                )),
            }
        })?;
    if Runner::of(command).is_none() {
        let known: Vec<&str> = Runner::ALL.iter().map(|runner| runner.word()).collect();
        return Err(maybe(format!(
            "the canary has no test for the runner of stages.attack.test (`{command}`): it has \
             one for {}. The attack runs its exploits with that command all the same",
            known.join(", ")
        )));
    }
    let head = devflow_engine::git::head_of(&project.root).map_err(|_| {
        maybe(format!(
            "the canary runs at HEAD, and {} has no commit yet",
            project.root.display()
        ))
    })?;
    Ok(Trial {
        root: project.root.clone(),
        head,
        command: command.to_owned(),
        sandbox,
    })
}

impl Trial {
    /// What the canary runs with, said before it runs: it may take as long
    /// as the project's tests take to build.
    fn said(&self) -> Vec<Said> {
        let image = match &self.sandbox.image {
            Some(image) => format!(", image {image}"),
            None => String::new(),
        };
        vec![
            ok(format!(
                "the attack's exploits run in {}{image}",
                self.sandbox.word()
            )),
            ok(format!(
                "its exploit test command is `{}`: the canary runs with it at HEAD {}, no \
                 model called",
                self.command,
                self.short()
            )),
        ]
    }

    /// HEAD as a report says a commit.
    fn short(&self) -> String {
        self.head.chars().take(12).collect()
    }

    /// The canary run in a throwaway worktree under `scratch`: how each of
    /// its two tests came back, and whether the attack is ready.
    fn ran(&self, scratch: &Path, limits: devflow_engine::sandbox::Limits) -> Vec<Said> {
        use devflow_engine::canary::NoCanary;
        let canary = match devflow_engine::canary::run(
            &self.root,
            &self.head,
            &self.command,
            &self.sandbox,
            scratch,
            limits,
        ) {
            Ok(canary) => canary,
            Err(NoCanary::NoPlace(places)) => return vec![no_place(&places)],
            Err(NoCanary::Unwritten(why)) => {
                return vec![bad(format!(
                    "the canary could not be written in a throwaway worktree of HEAD {}: {why}",
                    self.short()
                ))]
            }
        };
        let mut said = vec![
            came_back("red", "red, naming its test", &canary.red),
            came_back("green", "green, its test run", &canary.green),
        ];
        let left = self.sandbox.server.as_ref().map(|server| server.left());
        if let Some(left) = left.filter(|left| !left.is_empty()) {
            said.push(maybe(format!(
                "these files stay on this machine, so a test that needs one fails there: {}",
                left.join(", ")
            )));
        }
        if canary.ready() {
            said.push(ok(
                "the attack is ready here: its sandbox and its command ran an exploit test, \
                 red on its assertion and green without it",
            ));
        }
        said
    }
}

/// That no place took the canary: to fix, for nothing is proven, and with no
/// field to change, for the command may be right.
fn no_place(places: &[String]) -> Said {
    bad(format!(
        "no place was found for the canary: the command ran and its runner said it ran no test, \
         with the canary at {}. So this shows nothing of the attack, neither that it works nor \
         that its command is wrong. The runner takes tests only from where its configuration \
         says (`include`, `exclude`, `projects`, `testMatch`): run one of the project's own \
         unit tests with stages.attack.test to see that it does",
        places
            .iter()
            .map(|place| format!("`{place}`"))
            .collect::<Vec<_>>()
            .join(", ")
    ))
}

/// How one canary came back: as it should, or why not, with the line that
/// stopped it and the field of `stages.attack` to change.
fn came_back(colour: &str, wanted: &str, verdict: &devflow_engine::canary::Verdict) -> Said {
    if verdict.ok {
        return ok(format!("the {colour} canary came back {}", verdict.why));
    }
    let line = match &verdict.line {
        Some(line) => format!(
            ". The line that stopped it: `{}`",
            crate::flow::redact(line)
        ),
        None => String::new(),
    };
    let change = match verdict.field {
        Some("stages.attack.image") => {
            "stages.attack.image, to an image this machine has that holds the project's \
             runner: `devflow config set stages.attack.image <image>`"
        }
        Some("stages.attack.sandbox") => {
            "stages.attack.sandbox, to a sandbox that runs here: `devflow config set \
             stages.attack.sandbox <auto|bwrap|docker>`"
        }
        _ => {
            "stages.attack.test, to the command that runs one test of the project: `devflow \
             config set stages.attack.test '<command>'`"
        }
    };
    // Redacted as the line is: docker's line in it may be the test's own.
    bad(format!(
        "the {colour} canary did not come back {wanted}: {}{line}. Change {change}",
        crate::flow::redact(&verdict.why)
    ))
}

/// `devflow doctor --attack`: every finding of the attack's canary, run in
/// the attack's sandbox at HEAD under `scratch`, or why none ran. Each is
/// given to `say` as soon as it is known: the canary's two runs take as long
/// as the project's tests take to build.
pub fn proved(
    root: &Path,
    consent: &Consent,
    path: &std::ffi::OsStr,
    scratch: &Path,
    limits: devflow_engine::sandbox::Limits,
    say: &mut dyn FnMut(&Said),
) -> Vec<Said> {
    let trial = match trial(root, consent, path) {
        Ok(trial) => trial,
        Err(why) => {
            say(&why);
            return vec![why];
        }
    };
    let mut said = trial.said();
    said.iter().for_each(&mut *say);
    let ran = trial.ran(scratch, limits);
    ran.iter().for_each(say);
    said.extend(ran);
    said
}

/// Whether a finding is one to fix: the doctor then fails.
pub fn failed(said: &[Said]) -> bool {
    said.iter().any(|one| !one.ok && !one.optional)
}

/// A finding on a line of its own, marked ok, optional or to fix.
fn printed(one: &Said) {
    let mark = match (one.ok, one.optional) {
        (true, _) => "ok  ",
        (false, true) => "--  ",
        (false, false) => "FIX ",
    };
    println!("{mark}{}", one.what);
}

/// `devflow doctor`, or with `attack` its canary alone: non-zero when a
/// finding is to fix.
pub fn run(root: &Path, attack: bool) -> ExitCode {
    let said = if attack {
        let path = std::env::var_os("PATH").unwrap_or_default();
        let scratch = Project::at(root).cache().join("trees");
        let limits = devflow_engine::attack::limits();
        proved(
            root,
            &Consent::of_user(),
            &path,
            &scratch,
            limits,
            &mut printed,
        )
    } else {
        let machine = Machine::here();
        let bin = register::named(std::env::current_exe());
        let said = findings(root, &machine, &Consent::of_user(), &bin, &ancestors());
        said.iter().for_each(printed);
        said
    };
    if failed(&said) {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

#[cfg(test)]
#[path = "doctor_tests.rs"]
mod tests;
