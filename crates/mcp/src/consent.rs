//! What only the person decides, kept on their machine: devflow switched on
//! in a project, Decisions moved to `enforce` there, a team layer's command
//! confirmed at its commit, and the targets an attack may reach there, with
//! the addresses each name resolved to then. A terminal command with a
//! confirmation writes it (`devflow config set`, `devflow stage confirm`,
//! `devflow setup --attack`), or the person's own answer to the question the
//! MCP server asked them through the client (`elicitation/create`), or an
//! agent's `--yes`, when the person asked for it ([`crate::yes`]). Each yes
//! is kept with how it came, when, and what it was asked for. A tool's
//! arguments never write it.

use devflow_engine::paths::Real;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use devflow_engine::covers::Decided;
use devflow_engine::security::{Pins, MOST_PINNED};
use devflow_engine::server::Server;
use devflow_engine::Ask;
use serde::{Deserialize, Serialize};

const FILE: &str = "consent.json";
/// Whose turn it is to write it: locked, never read.
const TURN: &str = "consent.lock";
/// How long a write waits for its turn.
const WAITED: std::time::Duration =
    std::time::Duration::from_millis(if cfg!(test) { 1500 } else { 10_000 });
/// The newest confirmed commands kept: an old one that comes back is asked again.
const MOST_COMMANDS: usize = 256;
/// The newest yeses kept with how they came.
const MOST_GIVEN: usize = 256;

/// How the person said yes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum How {
    /// On a terminal, to a devflow command.
    Terminal,
    /// To the question the MCP server asked through the client.
    Elicitation,
    /// By an agent, with `--yes`, at the person's request.
    Agent,
    /// In a way a newer devflow keeps: the rest of the file still reads.
    #[serde(other)]
    Unknown,
}

/// One yes: what it allowed in which project, how, when, and what for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "Written", into = "Written")]
pub struct Given {
    pub project: String,
    pub what: String,
    pub how: How,
    /// As a run's stamp, UTC.
    pub at: String,
    /// What it was asked for: `attack`, `config set`, `setup`.
    pub asked_for: String,
}

/// [`Given`] as the file holds it. An agent's yes is written `terminal` with
/// `by: agent`: a devflow before 0.16 reads a `how` it does not know as a
/// file it cannot read, and its next write would lose every other yes.
#[derive(Serialize, Deserialize)]
struct Written {
    project: String,
    what: String,
    how: How,
    at: String,
    #[serde(rename = "for")]
    asked_for: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    by: Option<String>,
}

/// Who `by` names: an agent, with `--yes`.
const BY_AGENT: &str = "agent";

impl From<Written> for Given {
    fn from(kept: Written) -> Given {
        let agent = kept.by.as_deref() == Some(BY_AGENT);
        Given {
            project: kept.project,
            what: kept.what,
            how: if agent { How::Agent } else { kept.how },
            at: kept.at,
            asked_for: kept.asked_for,
        }
    }
}

impl From<Given> for Written {
    fn from(given: Given) -> Written {
        let agent = given.how == How::Agent;
        Written {
            project: given.project,
            what: given.what,
            how: if agent { How::Terminal } else { given.how },
            at: given.at,
            asked_for: given.asked_for,
            by: agent.then(|| BY_AGENT.to_owned()),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Kept {
    #[serde(default)]
    enabled: BTreeSet<String>,
    #[serde(default)]
    enforced: BTreeSet<String>,
    #[serde(default)]
    commands: Vec<String>,
    /// By project: the `security.targets` the person confirmed there.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    targets: BTreeMap<String, Vec<String>>,
    /// By project: the addresses each confirmed name resolved to then. A
    /// file from before has none, and its names are confirmed again.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pinned: BTreeMap<String, Pins>,
    /// By project: the `security.stack` the person confirmed there, and the
    /// SHA-256 of its compose file then.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    stacks: BTreeMap<String, (String, String)>,
    /// Each yes, how it came, when and what for; the newest last.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    given: Vec<Given>,
    /// By project: the parts of the attack's question the person answered
    /// there, which are not asked again.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    answered: BTreeMap<String, Vec<String>>,
    /// The offers the person said no to on this machine, not made again.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    declined: BTreeSet<String>,
    /// The projects where the person switched devflow off, and where they
    /// set Decisions back from enforce: a worktree's own no stands over its
    /// main checkout's yes.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    disabled: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    unenforced: BTreeSet<String>,
    /// By project, then by work item: the guarding settings the person
    /// confirmed a change may loosen, by their digest. Changed again, the
    /// digest no longer matches and the gate asks again.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    loosened: BTreeMap<String, BTreeMap<String, String>>,
    /// By project, then by work item, then by cell: the risky spots the
    /// person lets the item be done without.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    waived: BTreeMap<String, BTreeMap<String, BTreeMap<String, Waiver>>>,
    /// By project: the docker on another machine the person chose for its
    /// attack's exploits, and where it led then.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    servers: BTreeMap<String, Server>,
    /// By project, then by work item: the round of its attacks the person
    /// decided to go on from.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    rounds: BTreeMap<String, BTreeMap<String, Decided>>,
}

/// A waived cell: its files' digest then, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Waiver {
    pub digest: String,
    pub reason: String,
}

/// Where a project's switch comes from: its own decision, or, for a linked
/// worktree with none, its repository's main checkout's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Made {
    Here,
    Main(PathBuf),
}

/// The person's decisions, in one file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Consent {
    file: PathBuf,
    /// A host's own record of the two switches, which it keeps: devflow
    /// switched on, and Decisions on enforce. The file is not read for them.
    switches: Option<[bool; 2]>,
}

impl Consent {
    /// `$XDG_CONFIG_HOME/devflow/consent.json`.
    pub fn of_user() -> Consent {
        Consent::at(
            &devflow_engine::home::config_dir().unwrap_or_else(|| PathBuf::from(".devflow-home")),
        )
    }

    /// The file under `folder`.
    pub fn at(folder: &Path) -> Consent {
        Consent {
            file: folder.join(FILE),
            switches: None,
        }
    }

    /// `self`, with the switches as the host keeps them; the rest is still
    /// the file's.
    pub fn switched_by_host(self, enabled: bool, enforce: bool) -> Consent {
        Consent {
            switches: Some([enabled, enforce]),
            ..self
        }
    }

    fn kept(&self) -> Kept {
        std::fs::read_to_string(&self.file)
            .ok()
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default()
    }

    /// What is kept, and the one writer's turn until it is dropped: two setups
    /// at once would each read the file, and the last to write would lose the
    /// other's yes.
    fn alone(&self) -> Result<(std::fs::File, Kept), String> {
        let folder = self.file.parent().unwrap_or(Path::new("."));
        let at = folder.join(TURN);
        let said = |err: std::io::Error| format!("{}: {err}", at.display());
        std::fs::create_dir_all(folder).map_err(said)?;
        let turn = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&at)
            .map_err(said)?;
        let until = std::time::Instant::now() + WAITED;
        loop {
            match turn.try_lock() {
                Ok(()) => return Ok((turn, self.kept())),
                Err(std::fs::TryLockError::WouldBlock) if std::time::Instant::now() < until => {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                Err(std::fs::TryLockError::WouldBlock) => {
                    return Err(format!(
                        "{}: another devflow is writing it, and did not finish: run this again",
                        self.file.display()
                    ));
                }
                Err(std::fs::TryLockError::Error(err)) => return Err(said(err)),
            }
        }
    }

    fn keep(&self, kept: &Kept) -> Result<(), String> {
        let folder = self.file.parent().unwrap_or(Path::new("."));
        std::fs::create_dir_all(folder).map_err(|err| format!("{}: {err}", folder.display()))?;
        let text = serde_json::to_string_pretty(kept).unwrap_or_default();
        devflow_engine::fsguard::replace(folder, FILE, text.as_bytes())
            .map_err(|err| format!("{}: {err}", self.file.display()))
    }

    /// Whether the person said no to `offer` on this machine.
    pub fn declined(&self, offer: &str) -> bool {
        self.kept().declined.contains(offer)
    }

    /// Keeps the person's no to `offer`: it is not made again.
    pub fn decline(&self, offer: &str) -> Result<(), String> {
        let (_alone, mut kept) = self.alone()?;
        if kept.declined.insert(offer.to_owned()) {
            self.keep(&kept)
        } else {
            Ok(())
        }
    }

    /// Whether the person made `ask` in the project at `root`: there, or,
    /// in a linked worktree that has no decision of its own, in its
    /// repository's main checkout ([`Consent::made_where`]).
    pub fn made(&self, root: &Path, ask: Ask) -> bool {
        if let Some([enabled, enforce]) = self.switches {
            return match ask {
                Ask::Enable => enabled,
                Ask::Enforce => enforce,
            };
        }
        self.made_where(root, ask).is_some()
    }

    /// Where the person made `ask` for the project at `root`: in it, or in
    /// its repository's main checkout when `root` is a linked worktree with
    /// no decision of its own, a yes or a no; `None` when nowhere.
    pub fn made_where(&self, root: &Path, ask: Ask) -> Option<Made> {
        let kept = self.kept();
        let (on, off) = match ask {
            Ask::Enable => (&kept.enabled, &kept.disabled),
            Ask::Enforce => (&kept.enforced, &kept.unenforced),
        };
        let key = key_of(root);
        if on.contains(&key) {
            return Some(Made::Here);
        }
        if off.contains(&key) {
            return None;
        }
        let main = devflow_engine::fsguard::main_checkout(root)?;
        on.contains(&key_of(&main)).then_some(Made::Main(main))
    }

    /// The keys a project's decisions are read under, its own first: a
    /// linked worktree reads its main checkout's where it has none.
    fn keys_of(root: &Path) -> Vec<String> {
        let mut keys = vec![key_of(root)];
        if let Some(main) = devflow_engine::fsguard::main_checkout(root) {
            keys.push(key_of(&main));
        }
        keys
    }

    /// The one key `root`'s confirmed targets and their addresses are both
    /// read under: its own when it confirmed any, else its main checkout's.
    /// Never targets from one and addresses from the other.
    fn targets_key(kept: &Kept, root: &Path) -> Option<String> {
        Consent::keys_of(root)
            .into_iter()
            .find(|key| kept.targets.contains_key(key) || kept.pinned.contains_key(key))
    }

    /// The first of `root`'s keys ([`Consent::keys_of`]) `map` holds.
    fn own_or_main<T>(map: &mut BTreeMap<String, T>, root: &Path) -> Option<T> {
        Consent::keys_of(root)
            .iter()
            .find_map(|key| map.remove(key))
    }

    /// Keeps, or forgets, that the person made `ask` in the project.
    pub fn remember(&self, root: &Path, ask: Ask, yes: bool) -> Result<(), String> {
        if self.switches.is_some() {
            return Ok(());
        }
        let (_alone, mut kept) = self.alone()?;
        kept.switched(&key_of(root), ask, yes);
        self.keep(&kept)
    }

    /// The targets the person confirmed in the project at `root`.
    pub fn confirmed_targets(&self, root: &Path) -> Vec<String> {
        let mut kept = self.kept();
        Consent::targets_key(&kept, root)
            .and_then(|key| kept.targets.remove(&key))
            .unwrap_or_default()
    }

    /// Keeps `stack` as what the person confirmed in the project: its file
    /// and the SHA-256 of the stack as compose resolved it then; `None`
    /// forgets it.
    pub fn confirm_stack(&self, root: &Path, stack: Option<(&str, &str)>) -> Result<(), String> {
        let (_alone, mut kept) = self.alone()?;
        let key = key_of(root);
        match stack {
            Some((file, digest)) => {
                kept.stacks
                    .insert(key, (file.to_owned(), digest.to_owned()));
            }
            None => {
                kept.stacks.remove(&key);
            }
        }
        self.keep(&kept)
    }

    /// The server the person chose for the project's attack; `None` when its
    /// exploits run on this machine.
    pub fn server(&self, root: &Path) -> Option<Server> {
        Consent::own_or_main(&mut self.kept().servers, root)
    }

    /// Keeps `server` as the one the person chose for the project's attack,
    /// or with `None` this machine: a linked worktree's choice is its
    /// repository's, which both read.
    pub fn choose_server(
        &self,
        root: &Path,
        server: Option<&Server>,
        how: How,
        at: std::time::SystemTime,
    ) -> Result<(), String> {
        let (_alone, mut kept) = self.alone()?;
        let keys = Consent::keys_of(root);
        for key in &keys {
            kept.servers.remove(key);
        }
        let key = keys.last().cloned().unwrap_or_else(|| key_of(root));
        let what = match server {
            Some(server) => format!("the attack's exploits run on {}", server.name),
            None => "the attack's exploits run on this machine".to_owned(),
        };
        if let Some(server) = server {
            kept.servers.insert(key.clone(), server.clone());
        }
        kept.recorded(&key, &what, how, "attack", at);
        self.keep(&kept)
    }

    /// The stack the person confirmed in the project, and its digest then.
    pub fn confirmed_stack(&self, root: &Path) -> Option<(String, String)> {
        Consent::own_or_main(&mut self.kept().stacks, root)
    }

    /// The addresses each confirmed name resolved to then, by origin.
    pub fn pinned(&self, root: &Path) -> Pins {
        let mut kept = self.kept();
        let mut pins = Consent::targets_key(&kept, root)
            .and_then(|key| kept.pinned.remove(&key))
            .unwrap_or_default();
        for addresses in pins.values_mut() {
            addresses.truncate(MOST_PINNED);
        }
        pins
    }

    /// Keeps `targets` as what the person confirmed in the project, with
    /// the addresses `pins` holds for them: a target left out is no longer
    /// confirmed, and its addresses go.
    pub fn confirm_targets(
        &self,
        root: &Path,
        targets: &[String],
        pins: &Pins,
    ) -> Result<(), String> {
        let (_alone, mut kept) = self.alone()?;
        kept.targets_confirmed(&key_of(root), targets, pins);
        self.keep(&kept)
    }

    /// Whether the person confirmed that `item`'s change may loosen the
    /// review to the settings `digest` names, in this project.
    pub fn loosening_confirmed(&self, root: &Path, item: &str, digest: &str) -> bool {
        self.kept()
            .loosened
            .get(&key_of(root))
            .and_then(|items| items.get(item))
            .is_some_and(|kept| kept == digest)
    }

    /// Keeps the person's yes to `item`'s change loosening the review to
    /// the settings `digest` names: the newest [`MOST_COMMANDS`] items of a
    /// project are kept.
    pub fn confirm_loosening(&self, root: &Path, item: &str, digest: &str) -> Result<(), String> {
        let (_alone, mut kept) = self.alone()?;
        let items = kept.loosened.entry(key_of(root)).or_default();
        items.insert(item.to_owned(), digest.to_owned());
        while items.len() > MOST_COMMANDS {
            items.pop_first();
        }
        self.keep(&kept)
    }

    /// The round of `item`'s attacks the person last decided to go on from.
    pub fn went_on(&self, root: &Path, item: &str) -> Option<Decided> {
        self.kept().rounds.get(&key_of(root))?.get(item).cloned()
    }

    /// Keeps the person's decision that `item` goes on from `decided`, with
    /// those of [`MOST_COMMANDS`] items of a project at most.
    pub fn go_on(
        &self,
        root: &Path,
        item: &str,
        decided: Decided,
        how: How,
        at: std::time::SystemTime,
    ) -> Result<(), String> {
        let (_alone, mut kept) = self.alone()?;
        let key = key_of(root);
        let items = kept.rounds.entry(key.clone()).or_default();
        items.insert(item.to_owned(), decided);
        while items.len() > MOST_COMMANDS {
            // Never the one just decided.
            let Some(first) = items.keys().find(|name| *name != item).cloned() else {
                break;
            };
            items.remove(&first);
        }
        let what = format!("{item} goes on after its rounds of attack");
        kept.recorded(&key, &what, how, "attack", at);
        self.keep(&kept)
    }

    /// The cells of `item` the person waived in the project.
    pub fn waived(&self, root: &Path, item: &str) -> BTreeMap<String, Waiver> {
        Consent::own_or_main(&mut self.kept().waived, root)
            .and_then(|mut items| items.remove(item))
            .unwrap_or_default()
    }

    /// Keeps the person's waivers of `item`'s cells: the newest
    /// [`MOST_COMMANDS`] items of a project are kept.
    pub fn waive(
        &self,
        root: &Path,
        item: &str,
        waivers: &[(String, Waiver)],
    ) -> Result<(), String> {
        let (_alone, mut kept) = self.alone()?;
        let items = kept.waived.entry(key_of(root)).or_default();
        let cells = items.entry(item.to_owned()).or_default();
        cells.extend(waivers.iter().cloned());
        while items.len() > MOST_COMMANDS {
            items.pop_first();
        }
        self.keep(&kept)
    }

    /// Keeps that the person said yes to `what` in the project, `how`, at
    /// `at`, when asked for `asked_for`.
    pub fn record(
        &self,
        root: &Path,
        what: &str,
        how: How,
        asked_for: &str,
        at: std::time::SystemTime,
    ) -> Result<(), String> {
        let (_alone, mut kept) = self.alone()?;
        kept.recorded(&key_of(root), what, how, asked_for, at);
        self.keep(&kept)
    }

    /// The yeses kept for the project, oldest first.
    pub fn given(&self, root: &Path) -> Vec<Given> {
        let given = self.kept().given;
        let keys = Consent::keys_of(root);
        // Its own, else its main checkout's.
        keys.iter()
            .map(|key| {
                given
                    .iter()
                    .filter(|one| one.project == *key)
                    .cloned()
                    .collect::<Vec<_>>()
            })
            .find(|found| !found.is_empty())
            .unwrap_or_default()
    }

    /// The parts of the attack's question the person answered in the project.
    pub fn answered(&self, root: &Path) -> BTreeSet<String> {
        Consent::own_or_main(&mut self.kept().answered, root)
            .unwrap_or_default()
            .into_iter()
            .collect()
    }

    /// One answer of the person's in the project, kept in one write: devflow
    /// switched on, the targets they allowed with the addresses shown, each
    /// yes with how it came, and the parts of the question answered.
    pub fn keep_answer(&self, root: &Path, answer: &Answered) -> Result<(), String> {
        let (_alone, mut kept) = self.alone()?;
        let key = key_of(root);
        if answer.switched_on && self.switches.is_none() {
            kept.switched(&key, Ask::Enable, true);
        }
        if let Some((targets, pins)) = answer.targets {
            kept.targets_confirmed(&key, targets, pins);
        }
        for what in answer.yeses {
            kept.recorded(&key, what, answer.how, answer.asked_for, answer.at);
        }
        kept.parts_answered(&key, answer.parts);
        self.keep(&kept)
    }

    /// Whether the person confirmed the command with this fingerprint.
    pub fn command_confirmed(&self, print: &str) -> bool {
        self.kept().commands.iter().any(|one| one == print)
    }

    pub fn confirm(&self, print: &str) -> Result<(), String> {
        let (_alone, mut kept) = self.alone()?;
        if !kept.commands.iter().any(|one| one == print) {
            kept.commands.push(print.to_owned());
        }
        let over = kept.commands.len().saturating_sub(MOST_COMMANDS);
        kept.commands.drain(..over);
        self.keep(&kept)
    }
}

/// One answer of the person's, as [`Consent::keep_answer`] keeps it.
pub struct Answered<'a> {
    pub switched_on: bool,
    /// The targets now confirmed, with the addresses shown for them.
    pub targets: Option<(&'a [String], &'a Pins)>,
    /// What each yes allowed, as `given` names it.
    pub yeses: &'a [&'a str],
    pub parts: &'a [String],
    pub how: How,
    pub asked_for: &'a str,
    pub at: std::time::SystemTime,
}

impl Kept {
    fn switched(&mut self, key: &str, ask: Ask, yes: bool) {
        let (on, off) = match ask {
            Ask::Enable => (&mut self.enabled, &mut self.disabled),
            Ask::Enforce => (&mut self.enforced, &mut self.unenforced),
        };
        if yes {
            on.insert(key.to_owned());
            off.remove(key);
        } else {
            on.remove(key);
            off.insert(key.to_owned());
        }
    }

    fn targets_confirmed(&mut self, key: &str, targets: &[String], pins: &Pins) {
        let listed: Vec<String> = targets
            .iter()
            .take(devflow_engine::security::MOST_TARGETS)
            .cloned()
            .collect();
        let origins = devflow_engine::security::origins(&listed);
        let pins: Pins = pins
            .iter()
            .filter(|(origin, _)| origins.contains(origin))
            .map(|(origin, addresses)| {
                let most = addresses.len().min(MOST_PINNED);
                (origin.clone(), addresses[..most].to_vec())
            })
            .collect();
        if listed.is_empty() {
            self.targets.remove(key);
        } else {
            self.targets.insert(key.to_owned(), listed);
        }
        if pins.is_empty() {
            self.pinned.remove(key);
        } else {
            self.pinned.insert(key.to_owned(), pins);
        }
    }

    fn recorded(
        &mut self,
        key: &str,
        what: &str,
        how: How,
        asked_for: &str,
        at: std::time::SystemTime,
    ) {
        self.given.push(Given {
            project: key.to_owned(),
            what: what.to_owned(),
            how,
            at: devflow_engine::runs::stamp(at),
            asked_for: asked_for.to_owned(),
        });
        let over = self.given.len().saturating_sub(MOST_GIVEN);
        self.given.drain(..over);
    }

    /// `parts` answered in the project, the oldest dropped past the most kept.
    fn parts_answered(&mut self, key: &str, parts: &[String]) {
        if parts.is_empty() {
            return;
        }
        let answered = self.answered.entry(key.to_owned()).or_default();
        for part in parts {
            answered.retain(|one| one != part);
            answered.push(part.clone());
        }
        let over = answered.len().saturating_sub(MOST_COMMANDS);
        answered.drain(..over);
    }
}

/// A project by its root, resolved.
fn key_of(root: &Path) -> String {
    root.real()
        .unwrap_or_else(|_| root.to_path_buf())
        .display()
        .to_string()
}

#[cfg(test)]
#[path = "consent_tests.rs"]
mod tests;
