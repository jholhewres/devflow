//! `status`, `setup` and `set`: the project's state with what was detected,
//! a setup previewed and applied, and one field changed. Switching devflow
//! on and moving Decisions to `enforce` are the person's: in a terminal, or,
//! for the switch, by their own answer to the question the `setup` tool asks
//! them through the client once it wrote its files, as the `attack` tool
//! asks before it runs.

use std::path::Path;

use devflow_engine::config::{Agent, Config, Consolidate};
use devflow_engine::detect::{self, Cli, Machine};
use devflow_engine::folder::State;
use devflow_engine::preset::{self, Preset};
use devflow_engine::{proposal, setup, Ask, Proposal};
use serde_json::{json, Map, Value};

use super::{offered, Offered};
use crate::project::{self, Project};
use crate::server::Server;

/// The one command that sets devflow up and switches it on, which only the
/// person runs: on a terminal, where the client cannot ask them.
pub const SWITCH_ON: &str = "devflow setup";
/// The command that moves Decisions to enforce.
pub const ENFORCE: &str = "devflow config set decisions.mode enforce";

/// The word `status` says for `state`.
pub fn state_word(state: &State, active: bool) -> &'static str {
    match state {
        State::Missing => "no file",
        State::Invalid(..) => "invalid",
        State::Valid(..) if active => "active",
        State::Valid(..) => "disabled",
    }
}

/// The step `status` says comes next.
pub fn next_step(state: &State, switched_on: bool, active: bool) -> String {
    match state {
        _ if active => "start with `skill` devflow-briefing".to_owned(),
        State::Missing if switched_on => {
            "commit the devflow folder on the default branch: this checkout has no devflow.yaml"
                .to_owned()
        }
        State::Missing => "`setup` previews one".to_owned(),
        State::Invalid(..) => "`set` fixes the field the error names".to_owned(),
        State::Valid(..) => format!(
            "the person switches it on: `{SWITCH_ON}` in a terminal asks them once; where this \
             client can ask (MCP elicitation), so does the `setup` tool once it applied, and \
             the `attack` tool before it runs"
        ),
    }
}

pub fn status(server: &Server, _: Value) -> Result<Value, String> {
    let project = server.project();
    let mut said = status_of(&project, server);
    // Whether devflow's server reaches every Claude Code session, with the
    // offer to make it so; a tool's arguments never answer it.
    if let Some(claude) = crate::reach::offered(server, &crate::reach::Claude::here()) {
        said["claude_code"] = claude;
    }
    Ok(said)
}

pub fn status_of(project: &Project, server: &Server) -> Value {
    let state = project.read();
    let switched_on = server.consent.made(&project.root, Ask::Enable);
    let active = matches!(offered(&state, switched_on), Offered::Active(_));
    let mut detected = detect::detected(&project.root, machine(&project.root));
    // A scanner whose check devflow.yaml holds is settled, no longer open.
    if let State::Valid(_, config) = &state {
        detected.scanners.retain(|one| {
            !config
                .stages
                .execution
                .every_check()
                .any(|check| check.name == one.check.name)
        });
    }
    let layout = project.layout();
    let mut said = json!({
        "state": state_word(&state, active),
        "root": project.root,
        "file": layout.file,
        "folder": layout.dir,
        "yaml": Value::Null,
        "recommended_checks": preset::checks(&detected),
        "open": detect::open(&detected),
        "detected": detected,
        "next": next_step(&state, switched_on, active),
        "note": Value::Null,
    });
    if let Some(layered) = project.layered() {
        said["teams"] = json!(layered.teams);
        said["stages_from"] = json!(layered.stages_from);
    }
    // How each of the person's yeses here came: a terminal, or their answer
    // to the question asked through the client.
    let given = server.consent.given(&project.root);
    if !given.is_empty() {
        said["consent"] = json!(given);
    }
    let note = match &state {
        State::Missing if switched_on => Some(
            "The person switched devflow on here, but this checkout has no devflow.yaml: it is \
             on another branch, or was never committed."
                .to_owned(),
        ),
        State::Missing => Some("No devflow.yaml yet: `setup` previews one.".to_owned()),
        State::Invalid(text, invalid) => {
            said["yaml"] = json!(text);
            said["error"] = json!(invalid);
            Some(format!(
                "devflow.yaml is invalid, so the flow's tools stay off: {invalid}."
            ))
        }
        State::Valid(text, config) => {
            said["yaml"] = json!(text);
            said["config"] = config.to_json();
            let unread = devflow_engine::config::unread(text);
            said["unread"] = json!(unread);
            said["models"] = devflow_engine::models::plan(config, Agent::Claude);
            said["decisions"] = json!(super::jev::standing(project, config));
            if !config.security.is_empty() {
                let (in_force, left) = devflow_engine::security::in_force(
                    &config.security.targets,
                    &server.consent.confirmed_targets(&project.root),
                    &server.consent.pinned(&project.root),
                    &devflow_engine::security::resolved_here_all,
                );
                said["targets"] = json!({ "in_force": in_force, "left_out": left });
            }
            if let Some(spent) = devflow_engine::review::spent_newest(&project.runs()) {
                said["spent"] = spent;
            }
            let ledger = devflow_engine::attack_metrics::ledger(&project.runs().home);
            if !ledger.is_empty() {
                said["attack"] = devflow_engine::attack_metrics::project(
                    &ledger,
                    devflow_engine::models::attack_run(config),
                );
            }
            let unattacked = unattacked(project, config, &ledger);
            if !unattacked.is_empty() {
                said["attack"]["did_not_run"] = json!(unattacked);
            }
            let waiting = (!switched_on).then(|| {
                format!(
                    "devflow is set up here but not switched on. devflow.yaml's `enabled` is the \
                     file's switch (devpit's click writes it); devflow's own is kept on this \
                     machine, and only the person sets it: by their answer when the `setup` \
                     or the `attack` tool asks them through the client, or with `{SWITCH_ON}` \
                     in a terminal. No tool argument does it for them."
                )
            });
            let never = devflow_engine::sandbox::attacks_here()
                .err()
                .filter(|_| config.stages.attack.run != devflow_engine::config::AttackRun::Off)
                .map(|why| {
                    said["attack"]["runs_here"] = json!(false);
                    format!("{}: it has not run here.", crate::ready::capitalized(&why))
                });
            [
                waiting,
                never,
                unattacked_note(&unattacked),
                unread_note(&unread),
            ]
            .into_iter()
            .flatten()
            .reduce(|one, other| format!("{one} {other}"))
        }
    };
    said["note"] = json!(note);
    said
}

/// The open work items whose newest attack shows nothing and whose gate asks
/// for one, by the ledger's items: read from the report, whatever verdict an older devflow gave it.
fn unattacked(project: &Project, config: &Config, ledger: &[Value]) -> Vec<String> {
    let items: std::collections::BTreeSet<&str> = ledger
        .iter()
        .filter_map(|one| one["item"].as_str())
        .collect();
    use devflow_engine::work::{State, WorkItems};
    let (runs, lineage) = (project.runs(), project.lineage().ok());
    items
        .into_iter()
        .filter(|item| devflow_engine::work::plain_id(item))
        .filter(|item| {
            matches!(project.items().get(item), Ok(Some(found))
                if found.closed.is_none() && found.state != State::Done)
        })
        .filter(|item| {
            devflow_engine::covers::newest(&runs, lineage.as_ref(), item)
                .is_some_and(|(_, report)| devflow_engine::attack::unanswered(&report))
        })
        .filter(|item| super::gate::asks_for_attack(project, item, config))
        .map(str::to_owned)
        .collect()
}

/// What the person is told of the items [`unattacked`].
fn unattacked_note(items: &[String]) -> Option<String> {
    (!items.is_empty()).then(|| {
        format!(
            "The attack did not run on {}: no attacker's answer was read, or it tried nothing, so \
             it approves nothing. Run it again.",
            items.join(", ")
        )
    })
}

/// The fields left out rather than refused: one an older devflow read, each
/// said with why it is no longer read, and the rest, which a newer devflow
/// wrote or are misspelled.
pub fn unread_note(unread: &[devflow_engine::Invalid]) -> Option<String> {
    let (retired, rest): (Vec<_>, Vec<_>) = unread
        .iter()
        .partition(|one| one.message == devflow_engine::config::NO_BUDGET);
    let mut said: Vec<String> = retired.iter().map(|one| format!("{one}.")).collect();
    let named: Vec<String> = rest.iter().map(ToString::to_string).collect();
    if !named.is_empty() {
        said.push(format!(
            "This devflow does not read {}, and runs without it: a newer version wrote it, or \
             it is misspelled.",
            named.join("; ")
        ));
    }
    (!said.is_empty()).then(|| said.join(" "))
}

/// The open decision Decisions set up here leaves while the review merges
/// its findings as they are: a yes is the `set` entry
/// `review.consolidate: jev`, never written without it.
pub fn consolidation_offer(detected: &detect::Detected, config: &Config) -> Option<String> {
    let open = detected.decisions_key
        && config.decisions.use_
        && config.review.consolidate == Consolidate::Nothing;
    open.then(|| {
        "Decisions is set up here: should Jev consolidate the review's findings? A yes sets \
         `review.consolidate: jev`: each finding is sent to Decisions, never the diff, under its \
         daily cap; in shadow its word is only recorded, and once acting it sets aside what it \
         calls not real and joins the same problem said twice"
            .to_owned()
    })
}

/// A change refused when the file it leaves would not read over its layers.
fn layered_as(root: &Path, proposal: &Proposal) -> Result<(), String> {
    devflow_engine::layers::layered(root, &proposal.yaml, &project::home())
        .map(|_| ())
        .map_err(|invalid| format!("{invalid}"))
}

/// Why an apply is a preview again: the setup now is not the one shown.
pub fn unseen(shown: Option<&Proposal>, now: &Proposal) -> Option<String> {
    let Some(shown) = shown else {
        return Some("the person has not seen a preview of this setup".to_owned());
    };
    let changed = now.changed_since(shown)?;
    Some(match changed.is_empty() {
        true => "the files it writes changed since the preview the person saw".to_owned(),
        false => format!(
            "it changed since the preview the person saw ({})",
            changed.join(", ")
        ),
    })
}

/// What a written proposal leaves to the person, said as the commands to
/// run. After a setup the switch is left only while devflow is off here:
/// the person's yes to the tool's question leaves nothing of it.
fn waiting(proposal: &Proposal, switched_on: bool, after_setup: bool) -> Vec<String> {
    let mut asks = proposal.asks.clone();
    if after_setup {
        asks.retain(|ask| *ask != Ask::Enable);
        if !switched_on {
            asks.insert(0, Ask::Enable);
        }
    }
    asks.iter()
        .map(|ask| match ask {
            Ask::Enable => SWITCH_ON.to_owned(),
            Ask::Enforce => ENFORCE.to_owned(),
        })
        .collect()
}

/// What an applied setup says: the files written, and the switch, which is
/// on, or `off` with why the person's yes did not come.
pub fn applied_note(off: Option<&str>, waiting: &[String]) -> String {
    let on = match off {
        None => "devflow is on here.".to_owned(),
        Some(why) => format!(
            "{why} devflow stays off until the person runs `{SWITCH_ON}` in a terminal, which \
             asks them once."
        ),
    };
    let enforce = if waiting.iter().any(|one| one == ENFORCE) {
        format!(" Decisions stays in shadow until the person runs `{ENFORCE}`.")
    } else {
        String::new()
    };
    format!(
        "Written. devflow never commits: these files are the person's to commit on the default \
         branch, or a worktree started from it finds no setup. {on}{enforce}"
    )
}

pub fn setup(server: &Server, params: Value) -> Result<Value, String> {
    let project = server.project();
    let state = project.read();
    let word = params
        .get("preset")
        .and_then(Value::as_str)
        .unwrap_or(Preset::Recommended.word());
    let preset = Preset::of(word)
        .ok_or_else(|| format!("`{word}` is not a preset: recommended or custom"))?;
    let set: Map<String, Value> = match params.get("set") {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(set)) => set.clone(),
        Some(_) => return Err("`set` is an object of dotted path to value".to_owned()),
    };
    if set
        .keys()
        .any(|path| devflow_engine::security::persons_only(path))
    {
        return Err(devflow_engine::security::PERSONS_ONLY.to_owned());
    }
    let mut detected = detect::detected(&project.root, machine(&project.root));
    let proposal = proposal::setup_in(&project.layout(), &state, preset, &set, &detected)
        .map_err(|why| why.to_string())?;
    layered_as(&project.root, &proposal)?;
    // A scanner whose check this setup holds is settled, no longer open.
    detected.scanners.retain(|one| {
        !proposal
            .config
            .stages
            .execution
            .every_check()
            .any(|check| check.name == one.check.name)
    });
    let asked = params.get("apply").and_then(Value::as_bool) == Some(true);
    let mut shown = server.preview.lock().map_err(|_| "busy".to_owned())?;
    let moved = asked.then(|| unseen(shown.as_ref(), &proposal)).flatten();
    let apply = asked && moved.is_none();
    *shown = (!apply).then(|| proposal.clone());
    drop(shown);
    let execution = &proposal.config.stages.execution;
    let checks: Vec<Value> = execution
        .every_check()
        .map(|check| {
            let script = proposal.scripts.iter().find(|one| one.name == check.name);
            let release = execution.release.iter().any(|one| one.name == check.name);
            let mut said = json!({
                "name": check.name,
                "run": check.run,
                "command": script.map(|one| one.command.as_str()),
                "source": script.and_then(|one| one.source.as_deref()),
                "report": check.report,
            });
            if release {
                said["release"] = json!(true);
            }
            said
        })
        .collect();
    let planned = setup::with_unused(&project.root, &proposal.config, proposal.files.clone());
    let files = if apply {
        setup::write(&project.root, &planned)?
    } else {
        setup::preview(&project.root, &planned)
    };
    // The files are written: the switch is the person's own answer, asked
    // through the client. Nothing in this call's arguments is one.
    let switch = apply.then(|| crate::ready::after_setup(server, &project));
    let switched_on = matches!(switch, Some(Ok(_)));
    let off = match &switch {
        Some(Err(why)) => Some(why.as_str()),
        _ => None,
    };
    let waiting = if apply {
        waiting(&proposal, switched_on, true)
    } else {
        Vec::new()
    };
    let mut open = detect::open(&detected);
    // What no yes could write for the attack stage, said as the terminal does.
    if apply {
        let path = std::env::var_os("PATH").unwrap_or_default();
        let wanted = crate::ready::wanted(&project, &server.consent, &path, false);
        open.extend(wanted.ok().and_then(|wanted| wanted.unfound()));
    }
    open.extend(consolidation_offer(&detected, &proposal.config));
    let mut said = json!({
        "applied": apply,
        "preset": word,
        "yaml": proposal.yaml,
        "checks": checks,
        "files": files,
        "open": open,
        // Each scanner an open line offers, with the check a `set` entry
        // naming it would add.
        "scanners": detected.scanners,
        "unavailable": detected
            .every()
            .filter_map(|(one, kind)| {
                let why = one.unavailable.as_deref()?;
                Some(json!({ "kind": kind, "command": one.command, "source": one.source, "why": why }))
            })
            .collect::<Vec<_>>(),
        "asks": proposal.asks,
        "for_the_person": waiting,
        "note": match (apply, moved) {
            (true, _) => applied_note(off, &waiting),
            (false, Some(why)) => format!(
                "Nothing was written: {why}. This is the setup now: show it, and apply once the \
                 person says yes to it."
            ),
            (false, None) => "Nothing was written. apply: true writes these files, once the \
                person said yes to this preview."
                .to_owned(),
        },
    });
    if apply {
        said["switched_on"] = json!(switched_on);
    }
    if let Some(Ok(Some(answered))) = &switch {
        said["asked"] = answered.to_json();
    }
    Ok(said)
}

pub fn set(server: &Server, params: Value) -> Result<Value, String> {
    let project = server.project();
    let state = project.read();
    let path = params
        .get("path")
        .and_then(Value::as_str)
        .ok_or("pass the field as a dotted `path`, such as review.block_on")?;
    let value = params
        .get("value")
        .ok_or("pass the new `value` for the field")?;
    if devflow_engine::security::persons_only(path) {
        return Err(devflow_engine::security::PERSONS_ONLY.to_owned());
    }
    let proposal =
        proposal::set_in(&project.layout(), &state, path, value).map_err(|why| why.to_string())?;
    layered_as(&project.root, &proposal)?;
    let apply = params.get("apply").and_then(Value::as_bool) == Some(true);
    let before = match &state {
        State::Valid(_, config) => preset::value_at(&config.to_json(), path).clone(),
        _ => Value::Null,
    };
    let written = apply && !proposal.changes.is_empty();
    let planned = setup::with_unused(&project.root, &proposal.config, proposal.files.clone());
    let files = if written {
        setup::write(&project.root, &planned)?
    } else {
        setup::preview(&project.root, &planned)
    };
    if written && !proposal.config.enabled {
        // Switched off: switching on again is the person's again.
        let _ = server.consent.remember(&project.root, Ask::Enable, false);
    }
    let waiting = if apply {
        waiting(&proposal, true, false)
    } else {
        Vec::new()
    };
    let wrote = match (apply, written) {
        (true, true) => "Written. devflow never commits: the file is the person's to commit.",
        (true, false) => "Nothing was written to the file.",
        (false, _) => "Nothing was written. apply: true writes it, once the person said yes.",
    };
    let asked = if proposal.asks.is_empty() {
        String::new()
    } else {
        format!(
            " Switching devflow on and moving Decisions to enforce are never written by a tool: \
             the person runs `{SWITCH_ON}` or `{ENFORCE}` in a terminal."
        )
    };
    Ok(json!({
        "applied": written,
        "path": path,
        "before": before,
        "after": preset::value_at(&proposal.config.to_json(), path),
        "changes": proposal.changes,
        "yaml": proposal.yaml,
        "laid_out": proposal.laid_out,
        "files": files,
        "asks": proposal.asks,
        "for_the_person": waiting,
        "note": format!("{wrote}{asked}"),
    }))
}

/// What a setup reads of this machine: the reviewer CLIs, the Decisions key,
/// how the repository already works, and the `PATH` checks run with.
pub fn machine(root: &Path) -> Machine {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let clis = Agent::ALL
        .iter()
        .map(|agent| {
            let program = devflow_engine::agents::Cli::of(agent.word())
                .map_or(agent.word(), devflow_engine::agents::Cli::program);
            Cli {
                name: *agent,
                installed: devflow_engine::env::found_on(&path, program.as_ref()).is_some(),
                signed_in: None,
            }
        })
        .collect();
    Machine {
        clis,
        decisions_key: super::jev::key().is_some(),
        decisions_opted_out: false,
        branches: devflow_engine::git::branches(root).unwrap_or_default(),
        subjects: devflow_engine::git::subjects(root, 200),
        installed_skills: installed_skills(),
        path: Some(path),
    }
}

/// The skills already installed for Claude Code, by name.
fn installed_skills() -> Vec<String> {
    let Some(folder) = project::installed_skills_folder() else {
        return Vec::new();
    };
    let Ok(entries) = std::fs::read_dir(folder) else {
        return Vec::new();
    };
    entries
        .filter_map(Result::ok)
        .filter(|entry| entry.path().join("SKILL.md").is_file())
        .filter_map(|entry| entry.file_name().into_string().ok())
        .take(200)
        .collect()
}
