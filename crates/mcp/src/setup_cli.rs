//! `devflow setup`: the wizard. It finds the agent CLIs and IDEs here and
//! registers devflow with each the person says yes to, previews a
//! devflow.yaml for the project and writes it on a yes, switches devflow on
//! there, readying the attack with the same yes, and offers Decisions. Every
//! step asks first, on a terminal. `devflow setup --attack` asks only what
//! the attack needs, again: the question an MCP client that can ask shows
//! the person, for a client that cannot. With `--yes` an agent the person
//! asked accepts it all but what is theirs alone, which is listed.

use std::ffi::OsStr;
use std::path::Path;
use std::process::ExitCode;

use devflow_engine::detect;
use devflow_engine::folder::State;
use devflow_engine::preset::Preset;
use devflow_engine::{proposal, setup};
use serde_json::{Map, Value};

use crate::consent::Consent;
use crate::credentials;
use crate::flow::setup::SWITCH_ON;
use crate::project::Project;
use crate::ready::{Applied, Wanted};
use crate::register::{self, Machine};
use crate::yes::{self, Yes};

#[derive(clap::Args)]
pub struct Wizard {
    /// Where the project's setup starts: recommended or custom.
    #[arg(long, default_value = "recommended")]
    preset: String,
    /// Leave the agent CLIs and IDEs as they are.
    #[arg(long)]
    no_register: bool,
    /// Leave the project as it is.
    #[arg(long)]
    no_project: bool,
    /// Do not offer Decisions.
    #[arg(long)]
    no_jev: bool,
    /// Only what the attack needs here, asked again, with one yes: devflow
    /// switched on, its stage on, and the command that runs one exploit
    /// test, detected from the project; then the targets it may reach.
    #[arg(long)]
    attack: bool,
    /// With --attack: the command that runs one exploit test, given its path
    /// as $DEVFLOW_EXPLOIT, instead of the one detected. Over one
    /// devflow.yaml sets, it asks "replace <old> with <new>?"; with nobody
    /// to ask, it is refused with the `devflow config set` line.
    #[arg(long, requires = "attack")]
    test: Option<String>,
    /// With --attack: the image a docker sandbox runs the test in, instead
    /// of the one suggested. Over one devflow.yaml sets, it is asked as
    /// --test is.
    #[arg(long, requires = "attack")]
    image: Option<String>,
    /// With --attack: where this project's exploits run instead of docker on
    /// this machine: `ssh://<alias>` or a docker context's name, as the
    /// person names it; `local` comes back here. Shown with what goes there
    /// before the yes, and kept on this machine, never in devflow.yaml.
    #[arg(long, requires = "attack", conflicts_with_all = ["test", "image"])]
    server: Option<String>,
    /// For an agent, when the person asked for the setup: says yes for them
    /// to each step, shown as it is applied and kept as an agent's. What is
    /// the person's alone is left out and listed: a target off loopback, a
    /// command or image in place of the one set, the key of Decisions.
    #[arg(long)]
    yes: bool,
}

fn failed(why: &str) -> ExitCode {
    eprintln!("devflow: {why}");
    ExitCode::FAILURE
}

pub fn run(root: &Path, how: &Wizard) -> ExitCode {
    let Some(preset) = Preset::of(&how.preset) else {
        return failed(&format!(
            "`{}` is not a preset: recommended or custom",
            how.preset
        ));
    };
    let consent = Consent::of_user();
    let path = std::env::var_os("PATH").unwrap_or_default();
    let yes = Yes::of(how.yes);
    let confirm: Confirm = &|question: &str| yes::ask(yes, question);
    if let Some(name) = &how.server {
        return match crate::server_cli::choose(root, name, &consent, &path, yes, confirm) {
            Ok(()) => ExitCode::SUCCESS,
            Err(why) => failed(&why),
        };
    }
    if how.attack {
        return match attack(root, how, &consent, &path, confirm) {
            Ok(()) => ExitCode::SUCCESS,
            Err(why) => failed(&why),
        };
    }
    let steps: [(&str, bool); 3] = [
        ("tools", !how.no_register),
        ("project", !how.no_project),
        ("jev", !how.no_jev),
    ];
    let mut left = Vec::new();
    for (step, wanted) in steps {
        if !wanted {
            continue;
        }
        let done = match step {
            "tools" => tools(confirm).map(|()| Vec::new()),
            "project" => project(root, preset, &consent, &path, yes, confirm),
            _ => decisions(yes, confirm),
        };
        match done {
            Ok(more) => left.extend(more),
            Err(why) => return failed(&why),
        }
        println!();
    }
    left_said(&left);
    println!("Done. `devflow doctor` checks it all again.");
    ExitCode::SUCCESS
}

/// The person's answer to one question, on a terminal.
pub(crate) type Confirm<'a> = &'a dyn Fn(&str) -> Result<bool, String>;

/// What `--yes` did not accept, each with who decides it and how.
fn left_said(left: &[String]) {
    if left.is_empty() {
        return;
    }
    println!("Not accepted with --yes:");
    for one in left {
        println!("  - {one}");
    }
}

/// `devflow setup --attack`: the attack's question, shown with what was
/// detected (or given as a flag), applied after one yes; the targets listed
/// are asked on their own.
fn attack(
    root: &Path,
    how: &Wizard,
    consent: &Consent,
    path: &OsStr,
    confirm: Confirm,
) -> Result<(), String> {
    devflow_engine::sandbox::attacks_here()?;
    let project = Project::at(root);
    let mut wanted = crate::ready::wanted(&project, consent, path, true)?;
    let (test_set, image_set) = set_now(&project);
    // A flag is the person's own answer, over what was found.
    if let (Some(command), Some(_)) = (&how.test, &wanted.test) {
        let image = wanted
            .test
            .clone()
            .flatten()
            .map_or_else(String::new, |found| found.image);
        wanted.test = Some(Some(devflow_engine::detect::ExploitTest {
            command: command.clone(),
            source: "--test".to_owned(),
            image,
        }));
    }
    if let (Some(image), None) = (&how.image, &image_set) {
        wanted.image = Some(image.clone());
    }
    let yes = Yes::of(how.yes);
    // Over what is set, a flag replaces it only on the person's yes.
    let mut replacing = replaced(how, (test_set, image_set));
    let mut left = Vec::new();
    if yes == Yes::Agent {
        (wanted, left) = wanted.for_agent();
        // What a proof shows would be another command's word.
        left.extend(replacing.drain(..).map(|(field, old, new)| {
            let command = setting_said(field, &new);
            yes::persons_own(&format!("{field} in place of `{old}`"), &command)
        }));
    }
    let asking = wanted.needed() || wanted.optional();
    for (field, old, new) in &replacing {
        match *field {
            TEST => {
                wanted.test = Some(Some(devflow_engine::detect::ExploitTest {
                    command: new.clone(),
                    source: format!("--test, in place of `{old}`"),
                    image: String::new(),
                }))
            }
            _ => wanted.image = Some(new.clone()),
        }
    }
    if !asking && !left.is_empty() {
        return Err(format!("--yes accepts nothing here. {}", left.join(". ")));
    }
    if !asking && replacing.is_empty() {
        println!("The attack has what it needs here: nothing to ask.");
        return Ok(());
    }
    let ask = if asking {
        "Apply it?".to_owned()
    } else {
        replacing_said(&replacing)
    };
    // Where nobody can be asked, the command that sets each is said instead.
    let confirm = |question: &str| {
        confirm(question).map_err(|why| {
            if replacing.is_empty() {
                return why;
            }
            let lines: Vec<String> = replacing
                .iter()
                .map(|(field, _, new)| format!("`{}`", setting_said(field, new)))
                .collect();
            format!(
                "{why}. A flag replaces what devflow.yaml sets only on a yes: {}",
                lines.join(" and ")
            )
        })
    };
    match asked(&project, consent, &wanted, &ask, yes, &confirm)? {
        Some(applied) => said(&project, &applied),
        None => println!("Nothing was written, and nothing was switched on."),
    }
    left_said(&left);
    Ok(())
}

/// The command that sets `field` to `value`, as a shell reads it.
fn setting_said(field: &str, value: &str) -> String {
    let value = devflow_engine::sandbox::quoted(value);
    format!("devflow config set {field} {value}")
}

/// The exploit test command's field, and the docker image's.
const TEST: &str = "stages.attack.test";
const IMAGE: &str = "stages.attack.image";

/// Each flag given for a field devflow.yaml sets to something else: the
/// field, what it holds, and the flag's value.
fn replaced(
    how: &Wizard,
    (test, image): (Option<String>, Option<String>),
) -> Vec<(&'static str, String, String)> {
    [(TEST, test, &how.test), (IMAGE, image, &how.image)]
        .into_iter()
        .filter_map(|(field, set, given)| match (set, given) {
            (Some(set), Some(given)) if set != *given => Some((field, set, given.clone())),
            _ => None,
        })
        .collect()
}

/// The question that replaces what is set: `Replace `a` with `b`?`.
fn replacing_said(replacing: &[(&str, String, String)]) -> String {
    let each: Vec<String> = replacing
        .iter()
        .map(|(_, old, new)| format!("`{old}` with `{new}`"))
        .collect();
    format!("Replace {}?", each.join(" and "))
}

/// What devflow.yaml sets now for the attack: its exploit test command
/// and its docker image.
fn set_now(project: &Project) -> (Option<String>, Option<String>) {
    match project.read() {
        State::Valid(_, config) => (
            config.stages.attack.test.clone(),
            config.stages.attack.image.clone(),
        ),
        _ => (None, None),
    }
}

/// One question of devflow's on a terminal: what `wanted` asks, shown with
/// what was found, and applied after the person's yes to `ask`; the targets
/// listed are asked on their own. `None` after a no, which wrote nothing.
fn asked(
    project: &Project,
    consent: &Consent,
    wanted: &Wanted,
    ask: &str,
    yes: Yes,
    confirm: Confirm,
) -> Result<Option<Applied>, String> {
    let (message, schema) = wanted.question(project);
    let mut answer = crate::ready::defaults(&schema);
    let targets = answer.remove("targets");
    let mut shown = schema.clone();
    if let Some(fields) = shown["properties"].as_object_mut() {
        fields.remove("targets");
    }
    match yes {
        Yes::Person => {
            let shown = crate::ready::shown(&message, &shown, &answer);
            println!("{}\n", shown.trim_end());
        }
        Yes::Agent => {
            println!("Accepted with --yes, at the person's request:");
            for one in wanted.doing(project) {
                println!("  - {one}");
            }
            if let Some(runs) = wanted.runs_in() {
                println!("  - {runs}");
            }
        }
    }
    if !confirm(ask)? {
        return Ok(None);
    }
    if targets.is_some() {
        let about = schema["properties"]["targets"]["description"]
            .as_str()
            .unwrap_or_default();
        println!("\n{about}");
        let allowed = confirm("Allow these targets, on this machine?")?;
        answer.insert("targets".to_owned(), Value::Bool(allowed));
    }
    let applied = crate::ready::apply(
        project,
        consent,
        wanted,
        &answer,
        yes.how(),
        std::time::SystemTime::now(),
    )
    .map_err(|not| not.to_string())?;
    // A file written whole was not seen before the yes: the agent shows it.
    if let (Yes::Agent, true, State::Valid(text, _)) = (yes, wanted.setup, project.read()) {
        println!("\n{}\n", text.trim_end());
    }
    Ok(Some(applied))
}

/// What an applied answer did, said to the person.
fn said(project: &Project, applied: &Applied) {
    if applied.switched {
        println!("devflow is on here.");
    }
    if !applied.set.is_empty() {
        println!(
            "Set in {}: {}. devflow never commits: it is yours to commit.",
            project.layout().file,
            applied.set.join(", ")
        );
    }
    if !applied.targets.is_empty() {
        println!("Targets allowed: {}", applied.targets.join(", "));
    }
}

fn tools(confirm: Confirm) -> Result<(), String> {
    let machine = Machine::here();
    let bin = register::named(std::env::current_exe());
    let found: Vec<register::Tool> = register::ALL
        .into_iter()
        .filter(|tool| machine.found(*tool))
        .collect();
    if found.is_empty() {
        println!("No agent CLI or IDE found here: install one, then run `devflow register`.");
        return Ok(());
    }
    let names: Vec<&str> = found.iter().map(|tool| tool.id()).collect();
    println!("Agent CLIs and IDEs found: {}", names.join(", "));
    for tool in found {
        if register::registered(tool, &bin, &machine) {
            println!("{}: devflow is already registered", tool.id());
            continue;
        }
        if !confirm(&format!("Register devflow with {}?", tool.id()))? {
            continue;
        }
        for step in register::register(tool, &bin, &machine) {
            match register::carry(&step, false) {
                Ok(said) => println!("{}: {said}", tool.id()),
                Err(why) => eprintln!("{}: {why}", tool.id()),
            }
        }
    }
    Ok(())
}

/// The files the agent tools found here read in a project (Cursor's rule,
/// devflow's section of AGENTS.md for Codex), each written on a yes.
fn project_files(root: &Path, confirm: Confirm) -> Result<(), String> {
    let mut machine = Machine::here();
    machine.project = Some(root.to_path_buf());
    let bin = register::named(std::env::current_exe());
    for tool in [register::Tool::Cursor, register::Tool::Codex] {
        if !machine.found(tool) {
            continue;
        }
        for step in register::register(tool, &bin, &machine) {
            let (register::Step::Own { file, .. } | register::Step::Block { file, .. }) = &step
            else {
                continue;
            };
            let asked = format!("Add what {} reads to {}?", tool.id(), file.display());
            if register::carry(&step, true).is_ok_and(|said| said.starts_with("ok:"))
                || !confirm(&asked)?
            {
                continue;
            }
            match register::carry(&step, false) {
                Ok(said) => println!("{}: {said}", tool.id()),
                Err(why) => eprintln!("{}: {why}", tool.id()),
            }
        }
    }
    Ok(())
}

/// The wizard's project step: what `--yes` left for the person.
fn project(
    root: &Path,
    preset: Preset,
    consent: &Consent,
    path: &OsStr,
    yes: Yes,
    confirm: Confirm,
) -> Result<Vec<String>, String> {
    let project = Project::at(root);
    let layout = project.layout();
    println!("Project: {}", project.root.display());
    let state = project.read();
    if let State::Invalid(_, invalid) = &state {
        return Err(format!(
            "{} is invalid: {invalid}. Fix it, or ask an agent to with devflow's `set` tool.",
            layout.file
        ));
    }
    if matches!(state, State::Missing) {
        let machine = crate::flow::setup::machine(&project.root);
        let mut detected = detect::detected(&project.root, machine);
        // Looked up on the PATH this wizard probes the machine with.
        detected.scanners = detect::scanners(&project.root, path);
        let set = scanners_added(&detected, confirm)?;
        let made = proposal::setup_in(&layout, &state, preset, &set, &detected)
            .map_err(|why| why.to_string())?;
        let planned = setup::with_unused(&project.root, &made.config, made.files.clone());
        println!("\n{}\n", made.yaml.trim_end());
        for file in setup::preview(&project.root, &planned) {
            println!("  {} {}", file.change, file.path);
        }
        let asked: Vec<String> = detected.scanners.iter().map(detect::offer).collect();
        let open: Vec<String> = detect::open(&detected)
            .into_iter()
            .filter(|one| !asked.contains(one))
            .collect();
        if !open.is_empty() {
            println!("\nLeft open for you or your agent to settle:");
            for one in open {
                println!("  - {one}");
            }
        }
        if !confirm("\nWrite these files?")? {
            println!("Nothing was written. An agent can set it up with devflow's `setup` tool.");
            return Ok(Vec::new());
        }
        setup::write(&project.root, &planned)?;
        println!("Written. devflow never commits: these files are yours to commit.");
    } else {
        println!("{} is there already.", layout.file);
    }
    project_files(&project.root, confirm)?;
    switch(&project, consent, path, yes, confirm)
}

/// Each scanner found here, asked about on its own line: a yes is the
/// `set` entry that adds its check, as the `setup` tool takes one.
fn scanners_added(
    detected: &detect::Detected,
    confirm: Confirm,
) -> Result<Map<String, Value>, String> {
    let mut set = Map::new();
    for scanner in &detected.scanners {
        println!("{}", detect::offer(scanner));
        if confirm(&format!("Add the {} check?", scanner.check.name))? {
            let (path, check) = scanner.added();
            set.insert(path, check);
        }
    }
    Ok(set)
}

/// The wizard's last step in a project that has its devflow.yaml: devflow
/// switched on here and, with the same yes, what devflow found for an
/// attack stage the file has on (the exploit test command, the docker
/// image), said before it is asked, so `devflow setup --attack` is no second
/// step. What it did not find is said with the command that sets it.
fn switch(
    project: &Project,
    consent: &Consent,
    path: &OsStr,
    yes: Yes,
    confirm: Confirm,
) -> Result<Vec<String>, String> {
    let found = crate::ready::wanted(project, consent, path, false)?;
    let unfound = found.unfound();
    let (wanted, left) = match yes {
        Yes::Person => (found.for_wizard(), Vec::new()),
        Yes::Agent => found.for_wizard().for_agent(),
    };
    if !wanted.switch {
        println!("devflow is on here.");
    }
    if wanted.switch || wanted.optional() {
        let ask = if wanted.switch {
            "Switch devflow on in this project, on this machine?"
        } else {
            "Apply it?"
        };
        match asked(project, consent, &wanted, ask, yes, confirm)? {
            Some(applied) => said(project, &applied),
            None if wanted.switch => {
                println!(
                    "It stays off: `{SWITCH_ON}` asks again, and `devflow config set enabled \
                     true` switches it on too."
                );
                return Ok(left);
            }
            None => println!("Nothing was written."),
        }
    }
    if let Some(unfound) = unfound {
        println!("{unfound}");
    }
    Ok(left)
}

fn decisions(yes: Yes, confirm: Confirm) -> Result<Vec<String>, String> {
    if credentials::source().is_some() {
        println!("Decisions: a key is set (`devflow jev status`).");
        return Ok(Vec::new());
    }
    if yes == Yes::Agent {
        let key = yes::persons_own("the key of Decisions", "devflow jev setup");
        return Ok(vec![key]);
    }
    println!(
        "Decisions (Jev, through OpenRouter) judges a brief, a plan, review findings and the \
         gate on small states — never the diff. It is off until a key is set, and a project uses \
         it only where its devflow.yaml says `decisions: {{ use: true }}`."
    );
    if !confirm("Set it up now?")? {
        println!("Later: `devflow jev setup`.");
        return Ok(Vec::new());
    }
    crate::jev_cli::set_up(&crate::jev_cli::Setup::default()).map(|()| Vec::new())
}

#[cfg(test)]
#[path = "setup_cli_tests.rs"]
mod tests;
