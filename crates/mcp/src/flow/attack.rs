//! `attack`: the attack stage on a work item. devflow-security tries to
//! exploit the item's change headless, and the report is kept in a run of
//! the item with the exploits beside it; with `run` and `verified`, the
//! session's runs of those exploits are kept on the report.

use devflow_engine::paths::Real;
use std::time::{Duration, SystemTime};

use devflow_engine::attack::{self, Given};
use devflow_engine::config::Config;
use devflow_engine::evidence::Card;
use devflow_engine::review::{Git, Personas};
use serde_json::{json, Value};

use super::{context_of, item_here, item_of, redact, signed};
use crate::project::{self, Project};
use crate::server::Server;

/// The attacker's turn's timeout: how long one turn may take, against a hang.
pub const TIMEOUT: Duration = Duration::from_secs(40 * 60);

/// The answer with the report written beside it as md, JSON and SARIF and
/// its issue drafts, each named by its path.
fn with_files(folder: &std::path::Path, report: &Value, mut answer: Value) -> Value {
    match devflow_engine::attack_report::written(folder, report) {
        Ok(files) => {
            answer["files"] = json!(files
                .iter()
                .map(|file| folder.join(file).display().to_string())
                .collect::<Vec<_>>());
        }
        Err(why) => answer["files_error"] = json!(why),
    }
    answer
}

/// What became of the item's run in its lineage outside the checkout, from
/// which the item's next attack reads it: why, on the answer, when it was
/// not kept.
fn lineage_said(kept: Result<std::path::PathBuf, String>, answer: &mut Value) {
    if let Err(why) = kept {
        answer["lineage"] = json!(format!(
            "not kept for the item's next attack, which will not read this run: {why}"
        ));
    }
}

/// What the run teaches the next, kept in the lineage's home unless
/// `lessons` is off; one that cannot be kept costs the attack nothing.
fn taught(
    config: &Config,
    lineage: &Result<devflow_engine::runs::Runs, String>,
    item: &str,
    done: &attack::Done,
) {
    if config.learns() == devflow_engine::config::Lessons::Off {
        return;
    }
    if let Ok(lineage) = lineage {
        let _ =
            devflow_engine::lessons::attack_taught(&lineage.home, item, &done.stamp, &done.report);
    }
}

/// The lineage, when it holds the item's run, put back as it holds it: asked
/// before a call rewrites the run, which is kept again after only then.
fn held_in_lineage<'a>(
    lineage: &'a Result<devflow_engine::runs::Runs, String>,
    item: &str,
    folder: &std::path::Path,
) -> Result<&'a devflow_engine::runs::Runs, String> {
    let lineage = lineage.as_ref().map_err(String::clone)?;
    devflow_engine::lineage::restored(&lineage.home, item, folder)?;
    devflow_engine::lineage::held(&lineage.home, item, folder).map(|()| lineage)
}

/// What an attack that ran on its own says of how it ran.
pub const ON_ITS_OWN: &str = "devflow is not on in this project: the attack ran on your own layer and the exploit command devflow detected, with no target in force, and wrote nothing in the repository. `devflow setup --attack` on a terminal sets its command, sandbox and targets.";

/// Whether a call names no work item: a surface, or a range by its `head`.
pub fn without_item(params: &Value) -> bool {
    params.get("surface").is_some_and(|said| !said.is_null())
        || (item_of(params).is_none() && super::text(params, "head").is_some())
}

/// Whether an attack with no item runs on its own here: on the person's
/// layer and what devflow detects, asking nothing and writing nothing in
/// the repository. So where the project has no devflow.yaml, or one the
/// person has not switched on, whose commands are then not theirs yet. A
/// file that does not read is said, never passed over.
pub fn runs_on_its_own(state: &devflow_engine::State, switched_on: bool) -> Result<bool, String> {
    match state {
        devflow_engine::State::Invalid(..) => {
            Err("devflow.yaml does not read: `status` says why.".to_owned())
        }
        state => Ok(super::offered(state, switched_on) == super::Offered::Setup),
    }
}

/// `config` with the server the person chose for the project's exploits, kept
/// on this machine: nothing in a repository names one.
pub fn on_server(
    config: &Config,
    consent: &crate::consent::Consent,
    root: &std::path::Path,
) -> Config {
    let mut config = config.clone();
    config.stages.attack.server = consent.server(root);
    config
}

/// What an attack on its own runs on: the person's layer over the defaults,
/// with the command that runs one exploit, and its image, as devflow detects
/// them where the person's layer names none. No target is in force: one is
/// the project's to list and the person's to confirm.
pub fn own_config(project: &Project, consent: &crate::consent::Consent) -> Result<Config, String> {
    let mut config = devflow_engine::layers::personal_only(&project::home())
        .map_err(|invalid| invalid.to_string())?;
    let root = project.root.as_path();
    let attack = &mut config.stages.attack;
    if attack.test.is_none() {
        let detected = devflow_engine::detect::detected(root, super::setup::machine(root));
        if let Some(found) = devflow_engine::detect::exploit_test_at(root, &detected) {
            attack.test = Some(found.command);
            attack.image.get_or_insert(found.image);
        }
    }
    config.security.targets.clear();
    Ok(on_server(&config, consent, root))
}

/// The configuration an attack with no item runs on: its own where devflow
/// is not on here, else the project's with its attack stage on.
pub fn config_without_item(
    project: &Project,
    state: &devflow_engine::State,
    consent: &crate::consent::Consent,
) -> Result<Config, String> {
    if runs_on_its_own(
        state,
        consent.made(&project.root, devflow_engine::Ask::Enable),
    )? {
        return own_config(project, consent);
    }
    super::config_for(project, state, consent, "attack").cloned()
}

/// Where an attack with no item keeps its numbers: the project's ledger,
/// or devflow's cache where devflow is not on here, so a repository with no
/// devflow folder is left as it was.
fn ledger_of(project: &Project, consent: &crate::consent::Consent) -> std::path::PathBuf {
    let on_its_own = runs_on_its_own(
        &project.read(),
        consent.made(&project.root, devflow_engine::Ask::Enable),
    )
    .unwrap_or(false);
    if on_its_own {
        project.cache().join("ledger")
    } else {
        project.runs().home
    }
}

pub fn attack(server: &Server, params: Value) -> Result<Value, String> {
    // Before the person is asked anything for it.
    devflow_engine::sandbox::attacks_here()?;
    let project = server.project();
    if without_item(&params) {
        let state = project.read();
        let switched_on = server
            .consent
            .made(&project.root, devflow_engine::Ask::Enable);
        if runs_on_its_own(&state, switched_on)? {
            let config = own_config(&project, &server.consent)?;
            let mut answer = if params.get("surface").is_some_and(|said| !said.is_null()) {
                on_surface(server, &project, &config, &params, &super::review::reach)
            } else {
                on_range(server, &project, &config, &params, &super::review::reach)
            }?;
            answer["on_its_own"] = json!(ON_ITS_OWN);
            return Ok(answer);
        }
    }
    // What only the person gives is asked of them, never read from `params`.
    let launching = super::text(&params, "run").is_none();
    let asked = crate::ready::before_attack(server, &project, launching)?;
    let state = project.read();
    let config = super::config_for(&project, &state, &server.consent, "attack")?;
    let config = &on_server(config, &server.consent, &project.root);
    let mut answer = if params.get("surface").is_some_and(|said| !said.is_null()) {
        on_surface(server, &project, config, &params, &super::review::reach)
    } else if without_item(&params) {
        on_range(server, &project, config, &params, &super::review::reach)
    } else {
        on_item(server, &project, config, &params, &super::review::reach)
    }?;
    if let Some(asked) = asked {
        answer["asked"] = asked;
    }
    Ok(answer)
}

/// The attack on a range with no item: its run and each exploit kept in the
/// project's vault, outside the checkout, under the range's name.
pub fn on_range(
    server: &Server,
    project: &Project,
    config: &Config,
    params: &Value,
    reach: devflow_engine::review::Reach,
) -> Result<Value, String> {
    use devflow_engine::adhoc::{self, Subject};
    use devflow_engine::git;
    devflow_engine::sandbox::attacks_here()?;
    let said = |err: git::GitError| err.to_string();
    let revision = |key: &str| -> Result<String, String> {
        match super::text(params, key) {
            Some(word) if git::plain_revision(&word) => Ok(word),
            Some(_) => Err(format!("`{key}` is a branch or a commit")),
            None => Err("a range is attacked with `base` and `head`".to_owned()),
        }
    };
    let (base, head) = (revision("base")?, revision("head")?);
    let root = project.root.as_path();
    let head = git::commit_of(root, &head).map_err(said)?;
    let base = git::merge_base(root, &base, &head).map_err(said)?;
    let label = adhoc::label(
        &Subject::Range {
            base: base.clone(),
            head: head.clone(),
        },
        &base,
        &head,
    );
    let home = devflow_engine::vault::home(&project.cache(), root)?;
    let runs = devflow_engine::vault::runs(home, root);
    let ledger = ledger_of(project, &server.consent);
    if let Some(run) = super::text(params, "run") {
        return range_run(
            server,
            project,
            config,
            params,
            (&runs, &label, &run),
            (&ledger, reach),
        );
    }
    if params.get("verified").is_some() || params.get("prove").is_some() {
        return Err("`verified` and `prove` go with the range's attack `run`".to_owned());
    }
    let at = SystemTime::now();
    let tree = project.review_trees().join(format!(
        "attack-{label}-{}",
        devflow_engine::runs::stamp(at)
    ));
    git::add_detached(root, &tree, &head).map_err(said)?;
    let detached = super::review::Detached {
        root,
        at: tree.clone(),
    };
    let read = git::review_diff(&tree, &base, &head).map_err(said)?;
    if read.files.is_empty() || read.diff.trim().is_empty() {
        return Err(format!("nothing to attack: {base}..{head} changes nothing"));
    }
    let title = format!(
        "{}..{}",
        &base[..12.min(base.len())],
        &head[..12.min(head.len())]
    );
    let done = vaulted(
        project,
        config,
        &Vaulted {
            runs: &runs,
            ledger: &ledger,
            tree: &tree,
            label: &label,
            title: &title,
            git: Git {
                base: &base,
                head: &head,
                files: &read.files,
                diff: &read.diff,
            },
            retro: super::text(params, "mode").as_deref() == Some("retro"),
            at,
        },
        reach,
    );
    drop(detached);
    done
}

/// The attack on a surface: files and folders of the repository as they
/// stand at HEAD, with no change to read. Every path is checked, and the
/// files under them counted, before anything runs. Its run and each exploit
/// are kept in the vault as a range's are, under a name its paths and HEAD
/// make ([`devflow_engine::surface::label`]), so the same paths attacked at
/// a newer HEAD run again what this one left open.
pub fn on_surface(
    server: &Server,
    project: &Project,
    config: &Config,
    params: &Value,
    reach: devflow_engine::review::Reach,
) -> Result<Value, String> {
    use devflow_engine::{git, surface};
    devflow_engine::sandbox::attacks_here()?;
    let said = |err: git::GitError| err.to_string();
    if let Some(key) = ["item", "card", "base", "head", "mode", "flow"]
        .into_iter()
        .find(|key| params.get(key).is_some_and(|said| !said.is_null()))
    {
        return Err(format!(
            "a surface is attacked alone, as it stands at HEAD: leave out `{key}`"
        ));
    }
    if proving_of(params)? {
        return Err(
            "`prove` shows a fix between two commits: a surface has none to prove".to_owned(),
        );
    }
    let root = project.root.as_path();
    let paths = surface::paths(root, &surface_asked(params)?)?;
    let head = git::head_of(root).map_err(said)?;
    let held = surface::held(root, &head, &paths)?;
    let files = held.files;
    let label = surface::label(&paths, &head);
    let home = devflow_engine::vault::home(&project.cache(), root)?;
    let runs = devflow_engine::vault::runs(home, root);
    let ledger = ledger_of(project, &server.consent);
    if let Some(run) = super::text(params, "run") {
        if verified_of(params)?.is_empty() {
            return Err("with `run`, send `verified`: what each exploit run showed".to_owned());
        }
        // Kept by the HEAD it was attacked at: one that moved since is said.
        if runs.found(&label, Some(&run), attack::REPORT).is_none() {
            if let Some(was) = surface::moved_from(&runs, &label, &run, attack::REPORT) {
                let now: String = head.chars().take(12).collect();
                return Err(format!(
                    "HEAD moved since this surface's attack: run {run} was at {was}, HEAD is at {now}. A surface's run is kept by the HEAD it was attacked at: attack the surface again at this HEAD, or check out {was} to record what its exploits showed"
                ));
            }
        }
        return range_run(
            server,
            project,
            config,
            params,
            (&runs, &label, &run),
            (&ledger, reach),
        );
    }
    if params.get("verified").is_some_and(|said| !said.is_null()) {
        return Err("`verified` goes with the surface's attack `run`".to_owned());
    }
    let at = SystemTime::now();
    let tree = project.review_trees().join(format!(
        "attack-{label}-{}",
        devflow_engine::runs::stamp(at)
    ));
    git::add_detached(root, &tree, &head).map_err(said)?;
    let detached = super::review::Detached {
        root,
        at: tree.clone(),
    };
    let title = paths.join(", ");
    let done = vaulted(
        project,
        config,
        &Vaulted {
            runs: &runs,
            ledger: &ledger,
            tree: &tree,
            label: &label,
            title: &title,
            git: Git {
                base: &head,
                head: &head,
                files: &files,
                diff: "",
            },
            retro: false,
            at,
        },
        reach,
    );
    drop(detached);
    let mut answer = done?;
    answer["surface"] = json!(paths);
    if held.left_out > 0 {
        answer["left_out"] = json!(surface::left_out_said(held.left_out));
    }
    Ok(answer)
}

/// The paths a surface is asked with: a list of text.
fn surface_asked(params: &Value) -> Result<Vec<String>, String> {
    let refused = || {
        format!(
            "`surface` is a list of 1 to {} files or folders of the repository",
            devflow_engine::surface::MOST_PATHS
        )
    };
    params["surface"]
        .as_array()
        .ok_or_else(refused)?
        .iter()
        .map(|one| one.as_str().map(str::to_owned).ok_or_else(refused))
        .collect()
}

/// What an attack with no item is given: the vault's runs and the project's
/// ledger, the worktree it reads at HEAD, its name and title in the vault,
/// what it reads there, whether it is already in production, and when.
struct Vaulted<'a> {
    runs: &'a devflow_engine::runs::Runs,
    ledger: &'a std::path::Path,
    tree: &'a std::path::Path,
    label: &'a str,
    title: &'a str,
    git: Git<'a>,
    retro: bool,
    at: SystemTime,
}

/// An attack with no item, a range's or a surface's, run in its worktree:
/// its run and each exploit kept in the vault, and the answer naming them
/// and how one is copied into the repository once its fix lands.
fn vaulted(
    project: &Project,
    config: &Config,
    given: &Vaulted,
    reach: devflow_engine::review::Reach,
) -> Result<Value, String> {
    let teams = project.teams();
    let personal = project::personal_reviewers();
    let redacting = |text: &str| redact(text);
    let done = attack::attacked(&Given {
        root: given.tree,
        runs: given.runs,
        config,
        card: Card {
            id: given.label,
            title: given.title,
            body: "",
        },
        git: given.git,
        brief: None,
        evidence: None,
        review: None,
        env: &super::review::standalone_env(),
        at: given.at,
        timeout: TIMEOUT,
        reach,
        redact: &redacting,
        personas: Personas {
            dialect: &devflow_engine::Dialect::DEVFLOW,
            personal: personal.as_deref(),
            teams: &teams,
        },
        retro: given.retro,
        scratch: Some(&project.cache().join("trees")),
        flow: None,
        stack: None,
        ledger: Some(given.ledger),
        lineage: None,
        narrow: None,
    })?;
    let label = given.label;
    let folder = std::path::PathBuf::from(&done.folder);
    let mut answer = with_files(&folder, &done.report, attack::summary(&done));
    answer["attacked"] = json!(label);
    answer["vault"] = json!(done.folder);
    answer["next"] = json!(format!(
        "The exploits stay in the vault, outside the repository. `devflow attack {label} --promote <hypothesis> --run {}` copies one into the repository at its path, once its fix lands.",
        done.stamp
    ));
    Ok(answer)
}

/// A range's run in the vault, kept again: the session's runs of its
/// exploits (`verified`), or its confirmed exploits proven at their base and
/// at HEAD (`prove`). The attacker is not asked again.
fn range_run(
    server: &Server,
    project: &Project,
    config: &Config,
    params: &Value,
    (runs, label, run): (&devflow_engine::runs::Runs, &str, &str),
    (ledger, reach): (&std::path::Path, devflow_engine::review::Reach),
) -> Result<Value, String> {
    let verified = verified_of(params)?;
    let proving = proving_of(params)?;
    let at = runs
        .found(label, Some(run), attack::REPORT)
        .ok_or_else(|| format!("run {run} of {label} has no {}", attack::REPORT))?;
    let folder = at.parent().ok_or("a run has a folder")?.to_path_buf();
    // A range's run is the vault's: one found in the checkout, committed or
    // put there, is never proven nor counted.
    let checkout = project.root.real().unwrap_or(project.root.clone());
    if folder
        .real()
        .unwrap_or(folder.clone())
        .starts_with(&checkout)
    {
        return Err(format!(
            "run {run} of {label} is in the checkout, not in the vault: a range's run is read \
             only from the vault"
        ));
    }
    let report = match (proving, verified.is_empty()) {
        (true, true) => {
            let root = project.root.as_path();
            let head = devflow_engine::git::head_of(root).map_err(|err| err.to_string())?;
            let teams = project.teams();
            let personal = project::personal_reviewers();
            let redacting = |text: &str| redact(text);
            attack::prove_bypassing(
                &attack::Proving {
                    root,
                    folder: &folder,
                    config,
                    head: &head,
                    scratch: &project.cache().join("trees"),
                    at: SystemTime::now(),
                    stack: None,
                },
                Some((ledger, label)),
                &attack::Bypassing {
                    reach,
                    redact: &redacting,
                    personas: Personas {
                        dialect: &devflow_engine::Dialect::DEVFLOW,
                        personal: personal.as_deref(),
                        teams: &teams,
                    },
                    timeout: TIMEOUT,
                    env: &super::review::standalone_env(),
                },
            )?
        }
        (true, false) => return Err("`prove` and `verified` are two calls".to_owned()),
        (false, true) => {
            return Err(
                "with `run`, send `verified` (what each exploit run showed) or `prove: true`"
                    .to_owned(),
            )
        }
        (false, false) => {
            let targets = super::targets_in_force(project, config, &server.consent);
            devflow_engine::security::refused(&verified, &targets)?;
            let mut in_force = config.clone();
            in_force.security.targets = targets;
            attack::verified_into(&folder, &in_force, &verified, Some((ledger, label)))?
        }
    };
    let done = attack::Done {
        folder: folder.display().to_string(),
        stamp: run.to_owned(),
        report,
    };
    let mut answer = with_files(&folder, &done.report, attack::summary(&done));
    if proving {
        answer["proofs"] = proofs(&done.report);
    }
    answer["attacked"] = json!(label);
    answer["vault"] = json!(done.folder);
    Ok(answer)
}

/// Whether the call proves a run's confirmed exploits.
fn proving_of(params: &Value) -> Result<bool, String> {
    match params.get("prove") {
        None | Some(Value::Null) | Some(Value::Bool(false)) => Ok(false),
        Some(Value::Bool(true)) => Ok(true),
        Some(_) => Err("`prove` is true or false".to_owned()),
    }
}

/// Each proven hypothesis, with its proof.
fn proofs(report: &Value) -> Value {
    json!(report["hypotheses"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|one| !one["proof"].is_null())
        .map(|one| json!({ "id": one["id"], "status": one["status"], "proof": one["proof"] }))
        .collect::<Vec<_>>())
}

/// The `verified` the session sends: what each exploit run showed.
fn verified_of(params: &Value) -> Result<Vec<Value>, String> {
    match params.get("verified") {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(list)) if list.len() <= attack::MOST_HYPOTHESES => Ok(list.clone()),
        Some(Value::Array(_)) => Err(format!(
            "`verified` lists at most {} runs",
            attack::MOST_HYPOTHESES
        )),
        Some(_) => {
            Err("`verified` is a list of { hypothesis, result, evidence, test? }".to_owned())
        }
    }
}

/// The stack in force: the one devflow.yaml names, confirmed by the person,
/// and still what compose resolved when they did. Said why when it is not.
fn stack_in_force(
    server: &Server,
    project: &Project,
    config: &Config,
    // The file, docker, and the digest it resolves to now.
) -> Result<Option<(String, std::path::PathBuf, String)>, String> {
    let root = project.root.as_path();
    let Some(named) = config.security.stack.as_deref() else {
        return Ok(None);
    };
    let confirmed = server.consent.confirmed_stack(root);
    use devflow_engine::config::SandboxChoice;
    if matches!(
        config.stages.attack.sandbox,
        Some(SandboxChoice::Bwrap | SandboxChoice::Off)
    ) {
        return Err(
            "security.stack needs the docker sandbox: stages.attack.sandbox is docker or auto"
                .to_owned(),
        );
    }
    let docker = crate::register::on_path("docker").ok_or("security.stack needs docker")?;
    let (_, now) = devflow_engine::stack::resolved(&docker, root, named)?;
    in_force(confirmed, named, &now)?;
    Ok(Some((named.to_owned(), docker, now)))
}

/// Whether the stack `named`, resolving to `now`, is the one the person
/// confirmed: the same file, resolving to what it did then.
pub(crate) fn in_force(
    confirmed: Option<(String, String)>,
    named: &str,
    now: &str,
) -> Result<(), String> {
    let again = "the person confirms it with `devflow config set security.stack` in a terminal";
    match confirmed {
        None => Err(format!("security.stack is not confirmed: {again}")),
        Some((file, _)) if file != named => Err(format!(
            "security.stack names another file than the one confirmed: {again}"
        )),
        Some((_, digest)) if digest != now => {
            Err(format!("the stack changed since it was confirmed: {again}"))
        }
        Some(_) => Ok(()),
    }
}

/// The stack in force, started for this attack and taken down when dropped;
/// one named but not in force is never started, and why is said.
fn started_stack(
    server: &Server,
    project: &Project,
    config: &Config,
) -> Result<(Option<devflow_engine::stack::Up>, Option<String>), String> {
    if config.stages.attack.server.is_some() && config.security.stack.is_some() {
        return Ok((
            None,
            Some(devflow_engine::sandbox::NO_STACK_THERE.to_owned()),
        ));
    }
    match stack_in_force(server, project, config) {
        Ok(Some((file, docker, confirmed))) => devflow_engine::stack::up(
            &docker,
            &project.root,
            &file,
            &confirmed,
            &project.cache().join("stacks"),
            &devflow_engine::runs::stamp(SystemTime::now()),
        )
        .map(|up| (Some(up), None)),
        Ok(None) => Ok((None, None)),
        Err(why) => Ok((None, Some(why))),
    }
}

/// An item's run proven: its confirmed exploits at the commit each was
/// confirmed on and at HEAD, then a turn to get past each fix. The answer,
/// and the report as it is kept.
fn proved(
    server: &Server,
    project: &Project,
    config: &Config,
    (item, run, reach): (
        &devflow_engine::work::WorkItem,
        &str,
        devflow_engine::review::Reach,
    ),
) -> Result<(Value, Value), String> {
    let lineage = project.lineage();
    let at = project
        .runs()
        .found(&item.id, Some(run), attack::REPORT)
        .ok_or_else(|| format!("run {run} of {} has no {}", item.id, attack::REPORT))?;
    let folder = at.parent().ok_or("a run has a folder")?.to_path_buf();
    let root = project.root.as_path();
    let head = devflow_engine::git::head_of(root).map_err(|err| err.to_string())?;
    let (stack, _) = started_stack(server, project, config)?;
    let targets = super::targets_in_force(project, config, &server.consent);
    let env = context_of(project, item, &targets).environment();
    let teams = project.teams();
    let personal = project::personal_reviewers();
    let redacting = |text: &str| redact(text);
    let held = held_in_lineage(&lineage, &item.id, &folder);
    let report = attack::prove_bypassing(
        &attack::Proving {
            root,
            folder: &folder,
            config,
            head: &head,
            scratch: &project.cache().join("trees"),
            at: SystemTime::now(),
            stack: stack.as_ref(),
        },
        None,
        &attack::Bypassing {
            reach,
            redact: &redacting,
            personas: Personas {
                dialect: &devflow_engine::Dialect::DEVFLOW,
                personal: personal.as_deref(),
                teams: &teams,
            },
            timeout: TIMEOUT,
            env: &env,
        },
    )?;
    let done = attack::Done {
        folder: folder.display().to_string(),
        stamp: run.to_owned(),
        report,
    };
    signed(project, &item.id, &attack::comment(&done));
    let mut answer = with_files(&folder, &done.report, attack::summary(&done));
    answer["proofs"] = proofs(&done.report);
    let kept =
        held.and_then(|held| devflow_engine::lineage::kept_again(&held.home, &item.id, &folder));
    lineage_said(kept, &mut answer);
    taught(config, &lineage, &item.id, &done);
    Ok((answer, done.report))
}

/// What of the item is open, as the person is shown it to decide.
fn open_holes(project: &Project, config: &Config, item: &str) -> Vec<String> {
    let newest =
        devflow_engine::covers::newest(&project.runs(), project.lineage().ok().as_ref(), item);
    let Some((run, report)) = newest else {
        return Vec::new();
    };
    let held = report["hypotheses"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|one| {
            (one["status"] == "confirmed" || attack::fixed(one))
                && !attack::outside_diff(one)
                && attack::unproven(one).is_some()
        })
        .chain(attack::past_cap(&report))
        .filter(|one| {
            attack::held_severity(one)
                .is_some_and(|severity| config.review.block_on.contains(&severity))
        });
    held.map(|one| {
        let said = format!(
            "{} {} at {}:{} (run {run})",
            one["severity"].as_str().unwrap_or("?"),
            one["title"].as_str().unwrap_or_default(),
            one["file"].as_str().unwrap_or_default(),
            one["line"]
        );
        said.chars()
            .filter(|ch| !ch.is_control())
            .take(300)
            .collect()
    })
    .collect()
}

/// Nothing, while the item's rounds are not over. Once they are, only the
/// person's yes lets the attack go on: asked through the client, else the
/// agent is told to stop and call them.
fn going_on(server: &Server, project: &Project, config: &Config, item: &str) -> Result<(), String> {
    use crate::person::Answer;
    let Some((rounds, decided)) = super::covering::stopped(project, config, &server.consent, item)
    else {
        return Ok(());
    };
    let stop = devflow_engine::gate::stopped_said(rounds);
    if server.person.no_stands().is_some() {
        return Err(format!("The person said no a moment ago. {stop}."));
    }
    let open = open_holes(project, config, item);
    let listed = if open.is_empty() {
        "Its last fixes are proven or wait for a proof.".to_owned()
    } else {
        format!("Still open:\n- {}", open.join("\n- "))
    };
    let more = config.stages.attack.most_rounds();
    let answer = server.ask(
        &format!(
            "{rounds} rounds of devflow's attack in a row left a hole open in work item {item}. {listed}\nLet the agent go on for {more} more rounds? Yes accepts no hole: each still holds the item until its fix is proven. No stops the agent here."
        ),
        json!({ "type": "object", "properties": {} }),
    );
    match answer {
        Answer::Accepted(_) => server.consent.go_on(
            &project.root,
            item,
            decided,
            crate::consent::How::Elicitation,
            SystemTime::now(),
        ),
        Answer::Declined | Answer::Cancelled => {
            server.person.heard_no();
            Err(format!(
                "The person did not say yes to more rounds. {stop}."
            ))
        }
        Answer::Unasked(_) => Err(format!("{stop}.")),
    }
}

/// `devflow attack <item> --continue`: the person, on a terminal, lets the
/// item go on after its rounds are over.
pub fn continued(server: &Server, project: &Project, id: &str) -> Result<String, String> {
    devflow_engine::sandbox::attacks_here()?;
    let item = item_here(project, id)?;
    let state = project.read();
    let config = super::config_for(project, &state, &server.consent, "attack")?;
    let (config, _) = crate::guard::in_force(project, &server.consent, config, &item.id);
    let Some((rounds, decided)) =
        super::covering::stopped(project, &config, &server.consent, &item.id)
    else {
        return Ok(format!(
            "`{}` is not stopped at its rounds of attack: nothing to decide.",
            item.id
        ));
    };
    println!(
        "{rounds} rounds of the attack in a row left a hole open in `{}`:\n",
        item.id
    );
    for one in open_holes(project, &config, &item.id) {
        println!("  - {one}");
    }
    let more = config.stages.attack.most_rounds();
    println!("\nGoing on accepts none of them: each holds the item until its fix is proven.");
    if !crate::cli::confirmed(&format!("Let the agent go on for {more} more rounds?"))? {
        return Err("nothing changed: the item stays stopped".to_owned());
    }
    server.consent.go_on(
        &project.root,
        &item.id,
        decided,
        crate::consent::How::Terminal,
        SystemTime::now(),
    )?;
    Ok(format!("`{}` goes on for {more} more rounds.", item.id))
}

/// Whether the call asks for the whole of the item's change again.
fn whole_of(params: &Value) -> Result<bool, String> {
    match params.get("whole") {
        None | Some(Value::Null) | Some(Value::Bool(false)) => Ok(false),
        Some(Value::Bool(true)) if super::text(params, "base").is_some() => {
            Err("`whole` starts where the item did: leave out `base`".to_owned())
        }
        Some(Value::Bool(true)) => Ok(true),
        Some(_) => Err("`whole` is true or false".to_owned()),
    }
}

/// The fixes made since the item's newest attack, proven before any
/// attacker is asked: what the proof answered, and whether it ends the call
/// (a hole still open, or a way past its fix). `None` when there is nothing
/// to prove, or nothing changed since it was last tried.
fn proved_first(
    server: &Server,
    project: &Project,
    config: &Config,
    (item, reach): (
        &devflow_engine::work::WorkItem,
        devflow_engine::review::Reach,
    ),
) -> Result<Option<(Value, bool)>, String> {
    use devflow_engine::{covers, git};
    let root = project.root.as_path();
    let lineage = project.lineage().ok();
    let all = covers::all(&project.runs(), lineage.as_ref(), &item.id);
    if all.is_empty() || config.stages.attack.test.is_none() {
        return Ok(None);
    }
    let block_on = &config.review.block_on;
    // The newest run's open holes, and an earlier one's whose proof the code
    // left behind.
    let reopened = super::covering::standing(project, config, &item.id, None)
        .map(|standing| standing.left.covered.reopened)
        .unwrap_or_default();
    let moved =
        |at: &str| git::code_since(root, at, Some("HEAD")).map_or(true, |files| !files.is_empty());
    // Only a run beside the item is proven: a hole kept only in a copy is
    // run again by the attack.
    let beside = |run: &str| {
        let runs = project.runs();
        runs.found(&item.id, Some(run), attack::REPORT).is_some()
    };
    let changed = |report: &Value, one: &Value| {
        let at = one["proof"]["head"]["commit"].as_str();
        moved(at.or(report["head"].as_str()).unwrap_or_default())
    };
    let mut to_prove: Vec<&str> = Vec::new();
    let (newest, earlier) = all.split_last().ok_or("an item has an attack")?;
    for hole in &reopened {
        let held = earlier.iter().rev().find_map(|(run, report)| {
            let one = report["hypotheses"]
                .as_array()?
                .iter()
                .find(|one| one["title"] == hole.title.as_str() && attack::holds_by_proof(one))?;
            beside(run).then_some((run.as_str(), changed(report, one)))
        });
        if let Some((run, true)) = held {
            if !to_prove.contains(&run) {
                to_prove.push(run);
            }
        }
    }
    let (run, report) = newest;
    let open = attack::to_prove(report, block_on);
    if open.iter().any(|one| changed(report, one)) && beside(run) {
        to_prove.push(run);
    }
    let Some(newest) = to_prove.last() else {
        return Ok(None);
    };
    if !covers::loose(root)
        .map_err(|err| err.to_string())?
        .is_empty()
    {
        return Err(format!(
            "run {newest} has holes to prove shut: commit the fix first, the proof runs at HEAD's commit"
        ));
    }
    let mut last = Value::Null;
    for run in to_prove {
        let (mut answer, report) = match proved(server, project, config, (item, run, reach)) {
            Ok(done) => done,
            // One that cannot run here is the attack's to run again.
            Err(why) => return Ok(Some((json!({ "run": run, "error": why }), false))),
        };
        let still = attack::to_prove(&report, block_on)
            .into_iter()
            .any(|one| one["proof"]["head"]["result"] == "red" || one["bypass_of"].is_string());
        if still {
            answer["next"] = json!(format!(
                "No attacker read the change: a fix of run {run} does not hold yet. Fix what is still open there, all of it together, commit, and call the attack again: it proves the fixes first."
            ));
            return Ok(Some((answer, true)));
        }
        last = answer;
    }
    Ok(Some((last, false)))
}

/// The attack on an item, or the session's runs kept on one of its reports.
pub fn on_item(
    server: &Server,
    project: &Project,
    config: &Config,
    params: &Value,
    reach: devflow_engine::review::Reach,
) -> Result<Value, String> {
    devflow_engine::sandbox::attacks_here()?;
    let id = item_of(params).ok_or("the attack is asked with its `item`")?;
    let item = item_here(project, &id)?;
    // A change that loosens its own review is attacked on its BASE's settings.
    let (held, loosened) = crate::guard::in_force(project, &server.consent, config, &item.id);
    let config = &on_server(&held, &server.consent, &project.root);
    let runs = project.runs();
    // Refused before anything is written when it resolves in the checkout.
    let lineage = project.lineage();
    super::items::start_copied(project, &item.id);
    let verified = verified_of(params)?;
    let proving = proving_of(params)?;
    // What the session's runs showed is always taken: it asks no attacker.
    if verified.is_empty() {
        going_on(server, project, config, &item.id)?;
    }
    if proving {
        let run = super::text(params, "run").ok_or("`prove` goes with the attack's `run`")?;
        if !verified.is_empty() {
            return Err("`prove` and `verified` are two calls".to_owned());
        }
        return proved(server, project, config, (&item, &run, reach)).map(|(answer, _)| answer);
    }
    if let Some(run) = super::text(params, "run") {
        if verified.is_empty() {
            return Err("with `run`, send `verified`: what each exploit run showed".to_owned());
        }
        let targets = super::targets_in_force(project, config, &server.consent);
        devflow_engine::security::refused(&verified, &targets)?;
        let at = runs
            .found(&item.id, Some(&run), attack::REPORT)
            .ok_or_else(|| format!("run {run} of {} has no {}", item.id, attack::REPORT))?;
        let folder = at.parent().ok_or("a run has a folder")?.to_path_buf();
        let mut in_force = config.clone();
        in_force.security.targets = targets;
        let held = held_in_lineage(&lineage, &item.id, &folder);
        let report = attack::verified(&folder, &in_force, &verified)?;
        let done = attack::Done {
            folder: folder.display().to_string(),
            stamp: run,
            report,
        };
        signed(project, &item.id, &attack::comment(&done));
        let mut answer = with_files(&folder, &done.report, attack::summary(&done));
        let kept = held
            .and_then(|held| devflow_engine::lineage::kept_again(&held.home, &item.id, &folder));
        lineage_said(kept, &mut answer);
        taught(config, &lineage, &item.id, &done);
        return Ok(answer);
    }
    if !verified.is_empty() {
        return Err("`verified` goes with the attack's `run`".to_owned());
    }
    let root = project.root.as_path();
    let whole = whole_of(params)?;
    let said = |err: devflow_engine::git::GitError| err.to_string();
    let named = super::text(params, "base");
    // By itself it proves the fixes first, then reads what no attack read.
    // A flow named is read with all of the change.
    let by_itself = named.is_none() && !whole && super::text(params, "flow").is_none();
    let mut proven = None;
    if by_itself {
        match proved_first(server, project, config, (&item, reach))? {
            Some((answer, true)) => return Ok(answer),
            Some((answer, false)) => proven = Some(answer),
            None => {}
        }
    }
    let evidence = super::gate::newest(&runs, &item.id, "evidence.json");
    let standing = by_itself
        .then(|| {
            let evidence = evidence.as_ref().map(|(_, evidence)| evidence);
            super::covering::standing(project, config, &item.id, evidence)
        })
        .flatten();
    if let Some(standing) = &standing {
        let proved = proven
            .as_ref()
            .is_some_and(|answer| answer["error"].is_null());
        if let Some(why) = settled(project, config, &item.id, (standing, proved)) {
            return match proven {
                Some(mut answer) if answer["error"].is_null() => {
                    answer["next"] = json!(why);
                    Ok(answer)
                }
                _ => Err(why),
            };
        }
    }
    let started = project.start_of(&item.id);
    let base = devflow_engine::git::review_base(root, named.as_deref().or(started.as_deref()))
        .map_err(said)?;
    let head = devflow_engine::git::head_of(root).map_err(said)?;
    let mut read = devflow_engine::git::review_diff(root, &base, &head).map_err(said)?;
    if read.files.is_empty() || read.diff.trim().is_empty() {
        return Err(format!(
            "nothing to attack: the diff from BASE {base} is empty"
        ));
    }
    let cache = project.cache();
    let item_files = read.files.clone();
    // One of only what changed counts by its copy outside the checkout:
    // where that cannot be kept, the whole change is read.
    let since = standing.as_ref().and_then(|standing| {
        if standing.left.covered.unkept {
            return None;
        }
        let last = standing.left.covered.last.as_ref()?;
        let diff = standing.diff(root).ok()?;
        (!diff.trim().is_empty()).then_some((last, diff))
    });
    let mut narrow = None;
    let base = match (since, &standing) {
        (Some((last, diff)), Some(standing)) => {
            read.files = standing.left.covered.files.clone();
            read.diff = diff;
            narrow = Some(attack::Narrow {
                since: &last.run,
                files: &item_files,
                map: Some(&cache),
            });
            last.head.clone()
        }
        _ => base,
    };
    let targets = super::targets_in_force(project, config, &server.consent);
    let env = context_of(project, &item, &targets).environment();
    let review = super::gate::newest(&runs, &item.id, "findings.json");
    // A flow across repositories, from the project's workspace manifest.
    let flowed = match super::text(params, "flow") {
        Some(name) => {
            let workspace = devflow_engine::workspace::read(root)?.ok_or_else(|| {
                format!(
                    "`flow` names a flow of {}, which this project does not have",
                    devflow_engine::workspace::MANIFEST
                )
            })?;
            Some(devflow_engine::workspace::flowed(&workspace, &name)?)
        }
        None => None,
    };
    // One named but not in force is said, never started.
    let (stack, not_in_force) = started_stack(server, project, config)?;
    let teams = project.teams();
    let personal = project::personal_reviewers();
    let redacting = |text: &str| redact(text);
    let done = attack::attacked(&Given {
        root,
        runs: &runs,
        config,
        card: Card {
            id: &item.id,
            title: &item.title,
            body: &item.body,
        },
        git: Git {
            base: &base,
            head: &head,
            files: &read.files,
            diff: &read.diff,
        },
        brief: None,
        evidence: evidence.as_ref().map(|(_, evidence)| evidence),
        review: review.as_ref().map(|(_, findings)| findings),
        env: &env,
        at: SystemTime::now(),
        timeout: TIMEOUT,
        reach,
        redact: &redacting,
        personas: Personas {
            dialect: &devflow_engine::Dialect::DEVFLOW,
            personal: personal.as_deref(),
            teams: &teams,
        },
        retro: false,
        scratch: Some(&project.cache().join("trees")),
        flow: flowed.as_ref(),
        stack: stack.as_ref(),
        ledger: None,
        lineage: lineage.as_ref().ok(),
        narrow,
    })?;
    drop(stack);
    signed(project, &item.id, &attack::comment(&done));
    let folder = std::path::PathBuf::from(&done.folder);
    let mut answer = with_files(&folder, &done.report, attack::summary(&done));
    let kept = lineage
        .as_ref()
        .map_err(String::clone)
        .and_then(|lineage| devflow_engine::lineage::kept(&lineage.home, &item.id, &folder));
    lineage_said(kept, &mut answer);
    taught(config, &lineage, &item.id, &done);
    if let Some(narrow) = narrow {
        answer["since"] = json!({ "run": narrow.since, "files": read.files });
    }
    if let Some(proven) = proven {
        answer["proven_first"] = proven;
    }
    if let Some(why) = not_in_force {
        answer["stack"] = json!(why);
    }
    if let Some(loosened) = &loosened {
        answer["loosened"] = loosened.to_json();
    }
    Ok(answer)
}

/// Why no attacker is asked, with what comes next: the item's attacks read
/// all of its change, or this call `proved` its fixes and what they changed
/// is not due an attack. `None` when an attack has something to do.
fn settled(
    project: &Project,
    config: &Config,
    item: &str,
    (standing, proved): (&super::covering::Standing, bool),
) -> Option<String> {
    let covered = &standing.left.covered;
    let run = &covered.last.as_ref()?.run;
    let reports =
        devflow_engine::covers::all(&project.runs(), project.lineage().ok().as_ref(), item);
    // The newest shows nothing, and holds the gate: it is run again.
    if reports
        .last()
        .is_some_and(|(_, newest)| attack::unanswered(newest))
    {
        return None;
    }
    let (_, report) = reports.iter().find(|(name, _)| name == run)?;
    let block_on = &config.review.block_on;
    // An attack cut short, or with holes it did not run, is not over.
    let over = attack::answered_whole(report)
        && attack::env_held(report, block_on).is_empty()
        && attack::unrun(report, block_on).is_empty()
        && attack::past_cap(report).next().is_none()
        && covered.reopened.is_empty();
    if !over {
        return None;
    }
    if !covered.files.is_empty() {
        let done = proved && !standing.left.due && attack::to_prove(report, block_on).is_empty();
        return done.then(|| {
            format!(
                "The fixes of run {run} are proven and what they changed is not due an attack, so no attacker was asked: go on to the next stage. Called again, the attack reads what changed."
            )
        });
    }
    let next = if report["verdict"] == "request_changes" {
        "fix what it left open, all of it together, commit, and call the attack again: it proves the fixes first"
    } else {
        "go on to the next stage"
    };
    Some(format!(
        "Nothing changed since run {run} attacked this change, so no attacker was asked: {next}. `whole: true` attacks all of it again."
    ))
}

/// The attack asked with a review by name (`attack: true`), on the item it
/// reviewed: its answer, or why it did not run, beside the review's.
pub fn after_review(
    server: &Server,
    project: &Project,
    config: &Config,
    item: &str,
    reach: devflow_engine::review::Reach,
) -> Value {
    match on_item(server, project, config, &json!({ "item": item }), reach) {
        Ok(answer) => answer,
        Err(why) => json!({ "error": why }),
    }
}

#[cfg(test)]
mod tests {
    use super::{in_force, runs_on_its_own, without_item};
    use devflow_engine::config::{Config, Invalid};
    use devflow_engine::State;
    use serde_json::json;

    #[test]
    fn a_range_or_a_surface_runs_on_its_own_only_where_devflow_is_not_on() {
        let file = |enabled: bool| {
            let config = Config {
                enabled,
                ..Config::default()
            };
            State::Valid(String::new(), Box::new(config))
        };
        assert_eq!(runs_on_its_own(&State::Missing, false), Ok(true));
        // A switch with no file left is no devflow here.
        assert_eq!(runs_on_its_own(&State::Missing, true), Ok(true));
        assert_eq!(
            runs_on_its_own(&file(true), false),
            Ok(true),
            "never switched on"
        );
        assert_eq!(
            runs_on_its_own(&file(false), true),
            Ok(true),
            "the file is off"
        );
        assert_eq!(
            runs_on_its_own(&file(true), true),
            Ok(false),
            "devflow is on"
        );
        let unread = State::Invalid(
            None,
            Invalid {
                line: Some(2),
                field: "enabled".to_owned(),
                message: "is true or false".to_owned(),
            },
        );
        assert!(runs_on_its_own(&unread, false).is_err());
        assert!(runs_on_its_own(&unread, true).is_err());
    }

    #[test]
    fn only_a_surface_or_a_range_names_no_item() {
        assert!(without_item(&json!({ "surface": ["src"] })));
        assert!(without_item(&json!({ "base": "a", "head": "b" })));
        assert!(!without_item(&json!({ "item": "1", "head": "b" })));
        assert!(!without_item(&json!({ "card": "1" })));
        assert!(!without_item(&json!({ "base": "a" })), "an item's own base");
        assert!(!without_item(&json!({})));
    }

    #[test]
    fn a_stack_changed_since_it_was_confirmed_is_not_in_force() {
        let kept = Some(("compose.yaml".to_owned(), "d1".to_owned()));
        assert!(in_force(kept.clone(), "compose.yaml", "d1").is_ok());
        let changed = in_force(kept.clone(), "compose.yaml", "d2").expect_err("changed");
        assert!(
            changed.contains("changed since it was confirmed"),
            "{changed}"
        );
        assert!(in_force(kept, "other.yaml", "d1").is_err(), "another file");
        assert!(
            in_force(None, "compose.yaml", "d1").is_err(),
            "never confirmed"
        );
    }
}
