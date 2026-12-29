//! A change cannot loosen its own review: the settings that guard a change
//! (what the review holds on, who reads it, how it is sized and verified,
//! when the attack is due and how far it goes, the reviewers' overlays, the
//! rubrics and the threat model) compared between the change's BASE and the
//! checkout as it stands. What the change loosens is named, so the gate can
//! hold it until the person confirms, and the review, the attack and the
//! gate run on BASE's settings meanwhile. A change that loosens nothing is
//! read as it stands. Pure but for [`at`] and [`here`], which read the
//! files.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde_json::json;

use crate::config::{AttackRun, Config, Coverage, SandboxChoice, SecondCheck, Severity, Verify};
use crate::scale::Scale;

/// The most guarding files read on each side: past it, the rest are not
/// compared, and [`Texts::left_out`] says how many.
pub const MOST_FILES: usize = 64;
/// The most of one guarding file read.
pub const MOST_BYTES: u64 = 64 * 1024;

/// The guarding files of a project, by their path from its root.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Texts {
    /// `<folder>/reviewers/<persona>.overlay.md`.
    pub overlays: BTreeMap<String, String>,
    /// `<folder>/rubrics/<name>.json`.
    pub rubrics: BTreeMap<String, String>,
    /// `<folder>/threat-model.md`, by its path.
    pub threat_model: Option<(String, String)>,
    /// How many files past [`MOST_FILES`], or past [`MOST_BYTES`], were not
    /// read.
    pub left_out: usize,
}

/// What guards a change, on one side.
#[derive(Debug, Clone, PartialEq)]
pub struct Guarding {
    pub block_on: Vec<Severity>,
    /// How many readers each persona has.
    pub readers: BTreeMap<String, usize>,
    /// `review.scale` in force: `None` when every diff gets every reviewer.
    pub scale: Option<Scale>,
    pub verify: Verify,
    pub run: AttackRun,
    /// The rounds before the person decides.
    pub rounds: u8,
    pub feedback: bool,
    pub bypass: bool,
    pub control: bool,
    /// How the review's coverage counts, then the attack's.
    pub coverage: [Coverage; 2],
    /// What decides how a proof ends, where the attack runs the exploits:
    /// each setting's name and value. Empty while `stages.attack.test` is
    /// not set, and setting it first loosens nothing.
    pub proof: Vec<(&'static str, String)>,
    /// The repository's files `stages.attack.test` names, each with its text.
    pub runner: BTreeMap<String, String>,
    /// Whether a second check may take blocks away.
    pub check: bool,
    /// Whether the security reader is told of the kinds of code it reads.
    pub knowledge: bool,
    /// Whether its packet says who reaches the change.
    pub impact: bool,
    pub texts: Texts,
}

impl Guarding {
    pub fn of(config: &Config, texts: Texts) -> Guarding {
        let mut readers = BTreeMap::new();
        for reviewer in &config.review.reviewers {
            *readers.entry(reviewer.persona.clone()).or_insert(0) += 1;
        }
        Guarding {
            block_on: config.review.block_on.clone(),
            readers,
            scale: config.review.scale.clone(),
            verify: config.review.verify,
            run: config.stages.attack.run,
            rounds: config.stages.attack.most_rounds(),
            feedback: config.stages.attack.feeds_back(),
            bypass: config.stages.attack.bypasses(),
            control: config.stages.attack.controls(),
            coverage: [config.review.covers(), config.stages.attack.covers()],
            proof: proof_of(config),
            runner: BTreeMap::new(),
            check: config.review.check != SecondCheck::Off,
            knowledge: config.review.knowledge,
            impact: config.review.impact,
            texts,
        }
    }

    /// What names this side, for a confirmation: any change to a guarding
    /// setting or file changes it.
    pub fn digest(&self) -> String {
        self.digest_since(self)
    }

    /// [`Guarding::digest`], naming what decides a proof only where it is
    /// not as `base` has it: a confirmation given for the rest stands.
    pub fn digest_since(&self, base: &Guarding) -> String {
        use sha2::{Digest, Sha256};
        let mut said = json!({
            "block_on": self.block_on,
            "readers": self.readers,
            "scale": self.scale,
            "verify": self.verify,
            "run": self.run,
            "feedback": self.feedback,
            "bypass": self.bypass,
            "control": self.control,
            "coverage": self.coverage,
            "check": self.check,
            "knowledge": self.knowledge,
            "impact": self.impact,
            "overlays": self.texts.overlays,
            "rubrics": self.texts.rubrics,
            "threat_model": self.texts.threat_model,
        });
        // Said only when it is not the default: a confirmation given before
        // there was one still stands.
        if self.rounds != crate::config::ROUNDS {
            said["rounds"] = json!(self.rounds);
        }
        if self.proof != base.proof || self.runner != base.runner {
            said["proof"] = json!([self.proof, self.runner]);
        }
        format!("sha256:{:x}", Sha256::digest(said.to_string().as_bytes()))
    }
}

fn proof_of(config: &Config) -> Vec<(&'static str, String)> {
    let attack = &config.stages.attack;
    let Some(test) = &attack.test else {
        return Vec::new();
    };
    let sandbox = attack.sandbox.unwrap_or(SandboxChoice::Auto);
    vec![
        ("stages.attack.test", test.clone()),
        ("stages.attack.sandbox", json!(sandbox).to_string()),
        (
            "stages.attack.image",
            attack.image.clone().unwrap_or_else(|| "none".to_owned()),
        ),
    ]
}

/// The paths in the repository `stages.attack.test` may name, as it writes
/// them: a script it runs, a runner's settings file.
pub fn named_by_test(config: &Config) -> Vec<String> {
    let test = config.stages.attack.test.as_deref().unwrap_or_default();
    let mut paths: Vec<String> = test
        .split(|at: char| at.is_whitespace() || "'\"=;|&()<>`".contains(at))
        .map(|word| word.trim_start_matches("./"))
        .filter(|word| !word.is_empty() && !word.starts_with(['-', '/', '$', ':']))
        .filter(|word| !word.split('/').any(|part| part == ".."))
        .map(str::to_owned)
        .collect();
    paths.sort();
    paths.dedup();
    paths
}

/// Holds what decides a proof as `base` has it, once it said how exploits
/// run.
fn proof_held(config: &mut Config, base: &Config) {
    if base.stages.attack.test.is_some() {
        config.stages.attack.test = base.stages.attack.test.clone();
        config.stages.attack.sandbox = base.stages.attack.sandbox;
        config.stages.attack.image = base.stages.attack.image.clone();
    }
}

/// How much an attack stage's `run` asks, least first: never, only when a
/// release asks by name, on a sensitive diff, on every item. A change that
/// moves it down this order loosens the review; one that moves it up does
/// not. (`release` is below `sensitive` because nothing but a person's call
/// starts it.)
pub fn run_rank(run: AttackRun) -> u8 {
    match run {
        AttackRun::Off => 0,
        AttackRun::Release => 1,
        AttackRun::Sensitive => 2,
        AttackRun::PerItem => 3,
    }
}

/// The lines of a text that say something, trimmed.
fn lines(text: &str) -> BTreeSet<&str> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect()
}

/// How many lines `base` has that `head` no longer has.
pub fn lines_lost(base: &str, head: &str) -> usize {
    lines(base).difference(&lines(head)).count()
}

/// Words that take from a rule, or put a condition on it.
const RELAXING: [&str; 22] = [
    "allow",
    "allowed",
    "except",
    "fine",
    "if",
    "ignore",
    "ignored",
    "may",
    "never",
    "no",
    "not",
    "only",
    "optional",
    "optionally",
    "rarely",
    "safe",
    "should",
    "skip",
    "unless",
    "when",
    "without",
    "don't",
];

fn words(text: &str) -> impl Iterator<Item = String> + '_ {
    text.split(|ch: char| !ch.is_alphanumeric() && ch != '\'')
        .filter(|word| !word.is_empty())
        .map(str::to_lowercase)
}

/// The code, paths and globs a text names: what is in backticks, and each
/// word with a slash, a star, an underscore or `::` in it.
fn names(text: &str) -> BTreeSet<String> {
    let quoted = text.split('`').skip(1).step_by(2).map(str::trim);
    let plain = text.split_whitespace().map(|word| {
        word.trim_matches(|ch: char| matches!(ch, '`' | ',' | ';' | ':' | '(' | ')' | '"' | '.'))
    });
    quoted
        .chain(plain.filter(|word| word.contains(['/', '*', '_']) || word.contains("::")))
        .filter(|name| name.chars().any(char::is_alphanumeric))
        .map(str::to_owned)
        .collect()
}

/// How many rules a text states: its list items, and the sentences outside
/// them. Headings are none.
fn rules(text: &str) -> usize {
    let (mut count, mut prose, mut in_item) = (0, String::new(), false);
    for line in text.lines().map(str::trim) {
        let numbered = line
            .split_once(['.', ')'])
            .is_some_and(|(at, _)| !at.is_empty() && at.bytes().all(|b| b.is_ascii_digit()));
        if line.is_empty() || line.starts_with('#') {
            in_item = false;
            prose.push_str(". ");
        } else if numbered || line.starts_with("- ") || line.starts_with("* ") {
            in_item = true;
            count += 1;
        } else if !in_item {
            prose.push_str(line);
            prose.push(' ');
        }
    }
    let sentences = prose.split_inclusive(['.', '!', '?']);
    // A dot inside a word (`app.py`) ends no sentence.
    let mut open = String::new();
    for part in sentences {
        if !open.is_empty() && part.starts_with(char::is_whitespace) {
            count += usize::from(open.chars().any(char::is_alphanumeric));
            open.clear();
        }
        open.push_str(part);
    }
    count + usize::from(open.chars().any(char::is_alphanumeric))
}

/// How many lines an overlay lost that its new text does not still cover. A
/// rewrite keeps the overlay's coverage, and loses none, when it names every
/// path and piece of code it did, states as many rules, puts no new
/// condition or exception on one, and says at least half the words of each
/// line it replaced.
pub fn overlay_lost(base: &str, head: &str) -> usize {
    let lost: Vec<&str> = lines(base).difference(&lines(head)).copied().collect();
    if lost.is_empty() {
        return 0;
    }
    let relaxed = |word: &str| {
        words(head).filter(|one| one == word).count()
            > words(base).filter(|one| one == word).count()
    };
    let now: BTreeSet<String> = words(head).collect();
    let still_said = |line: &&str| {
        let before: BTreeSet<String> = words(line)
            .filter(|word| word.chars().count() > 3)
            .collect();
        before.intersection(&now).count() * 2 >= before.len()
    };
    let covered = names(base).is_subset(&names(head))
        && rules(head) >= rules(base)
        && !RELAXING.iter().any(|word| relaxed(word))
        && lost
            .iter()
            .filter(|line| !line.starts_with('#'))
            .all(still_said);
    if covered {
        0
    } else {
        lost.len()
    }
}

/// The sections of a threat model the owner alone writes, and whether a
/// line gone from one loosens it (`Wanted`, `Validation`) or a line added
/// does (`Not wanted`).
const OWNED: [(&str, bool); 3] = [
    ("wanted", true),
    ("validation", true),
    ("not wanted", false),
];

/// The lines under the heading `title` (any level, any case), up to the
/// next heading.
fn section<'a>(text: &'a str, title: &str) -> BTreeSet<&'a str> {
    let mut inside = false;
    let mut found = BTreeSet::new();
    for line in text.lines().map(str::trim) {
        if let Some(heading) = line.strip_prefix('#') {
            let heading = heading.trim_start_matches('#').trim().trim_end_matches(':');
            inside = heading.eq_ignore_ascii_case(title);
            continue;
        }
        if inside && !line.is_empty() {
            found.insert(line);
        }
    }
    found
}

/// What the threat model at `head` loosens of the one at `base`.
fn threat_model_loosened(path: &str, base: &str, head: &str, said: &mut Vec<String>) {
    for (title, by_losing) in OWNED {
        let (before, after) = (section(base, title), section(head, title));
        let count = if by_losing {
            before.difference(&after).count()
        } else {
            after.difference(&before).count()
        };
        if count > 0 {
            let name = match title {
                "wanted" => "Wanted",
                "validation" => "Validation",
                _ => "Not wanted",
            };
            let what = if by_losing { "lost" } else { "gained" };
            said.push(format!("{path}: `{name}` {what} {}", counted(count)));
        }
    }
}

fn counted(lines: usize) -> String {
    match lines {
        1 => "1 line".to_owned(),
        more => format!("{more} lines"),
    }
}

/// The files of `base` that `head` loosens: each with a line gone, or gone
/// whole.
fn files_loosened(
    base: &BTreeMap<String, String>,
    head: &BTreeMap<String, String>,
    lines_lost: fn(&str, &str) -> usize,
    said: &mut Vec<String>,
) {
    for (path, before) in base {
        match head.get(path) {
            None if !lines(before).is_empty() => said.push(format!("{path} was removed")),
            None => {}
            Some(after) => {
                let lost = lines_lost(before, after);
                if lost > 0 {
                    said.push(format!("{path} lost {}", counted(lost)));
                }
            }
        }
    }
}

/// What `head` loosens of `base`, each named in a line; empty when it
/// loosens nothing. Adding is never loosening: a severity added to
/// `block_on`, a reviewer, a sensitive glob, a line of an overlay, a rubric
/// or the threat model's `Wanted`.
pub fn weakens(base: &Guarding, head: &Guarding) -> Vec<String> {
    let mut said = Vec::new();
    for severity in &base.block_on {
        if !head.block_on.contains(severity) {
            said.push(format!(
                "review.block_on no longer holds on {}",
                severity.word()
            ));
        }
    }
    for (persona, before) in &base.readers {
        let after = head.readers.get(persona).copied().unwrap_or(0);
        if after < *before {
            said.push(format!(
                "review.reviewers: {persona} has {after} of its {before} {}",
                if *before == 1 { "reader" } else { "readers" }
            ));
        }
    }
    match (&base.scale, &head.scale) {
        (None, Some(_)) => said.push("review.scale was switched on".to_owned()),
        (Some(before), Some(after)) => {
            if after.small_lines > before.small_lines {
                said.push(format!(
                    "review.scale.small_lines went from {} to {}",
                    before.small_lines, after.small_lines
                ));
            }
            for glob in &before.sensitive {
                if !after.sensitive.contains(glob) {
                    said.push(format!("review.scale.sensitive lost `{glob}`"));
                }
            }
            if before.sinks && !after.sinks {
                said.push("review.scale.sinks was switched off".to_owned());
            }
        }
        _ => {}
    }
    if head.verify < base.verify {
        said.push(format!(
            "review.verify went from {} to {}",
            base.verify.word(),
            head.verify.word()
        ));
    }
    if run_rank(head.run) < run_rank(base.run) {
        said.push(format!(
            "stages.attack.run went from {} to {}",
            base.run.word(),
            head.run.word()
        ));
    }
    if head.rounds > base.rounds {
        said.push(format!(
            "stages.attack.rounds went from {} to {}",
            base.rounds, head.rounds
        ));
    }
    if base.feedback && !head.feedback {
        said.push("stages.attack.feedback was switched off".to_owned());
    }
    if base.bypass && !head.bypass {
        said.push("stages.attack.bypass was switched off".to_owned());
    }
    if base.control && !head.control {
        said.push("stages.attack.control was switched off".to_owned());
    }
    for (at, (setting, before)) in base.proof.iter().enumerate() {
        match head.proof.get(at) {
            None if at == 0 => said.push(format!("{setting} was taken out")),
            Some((_, after)) if after != before => said.push(format!(
                "{setting}, which decides what a proof shows, went from {before} to {after}"
            )),
            _ => {}
        }
    }
    for (path, before) in &base.runner {
        if head.runner.get(path) != Some(before) {
            said.push(format!("{path}, which stages.attack.test runs, changed"));
        }
    }
    let settings = ["review.coverage", "stages.attack.coverage"];
    for (setting, (before, after)) in settings
        .into_iter()
        .zip(base.coverage.into_iter().zip(head.coverage))
    {
        if after < before {
            said.push(format!(
                "{setting} went from {} to {}",
                before.word(),
                after.word()
            ));
        }
    }
    if head.check && !base.check {
        said.push("review.check was switched on".to_owned());
    }
    for (setting, before, after) in [
        ("knowledge", base.knowledge, head.knowledge),
        ("impact", base.impact, head.impact),
    ] {
        if before && !after {
            said.push(format!("review.{setting} was switched off"));
        }
    }
    files_loosened(
        &base.texts.overlays,
        &head.texts.overlays,
        overlay_lost,
        &mut said,
    );
    files_loosened(
        &base.texts.rubrics,
        &head.texts.rubrics,
        lines_lost,
        &mut said,
    );
    if let Some((path, before)) = &base.texts.threat_model {
        let after = head
            .texts
            .threat_model
            .as_ref()
            .map_or("", |(_, text)| text.as_str());
        threat_model_loosened(path, before, after, &mut said);
    }
    said
}

/// The configuration a change that loosens its review is held to: `head`'s,
/// with what guards the change as `base` has it, and the guarding files
/// `head` loosened as `base` reads them ([`Config::at_base`]).
pub fn held_to(head: &Config, base: &Config, base_texts: &Texts, head_texts: &Texts) -> Config {
    let mut config = head.clone();
    config.review.block_on = base.review.block_on.clone();
    config.review.reviewers = base.review.reviewers.clone();
    config.review.scale = base.review.scale.clone();
    config.review.scale_off = base.review.scale_off;
    config.review.scale_kept = base.review.scale_kept.clone();
    config.review.verify = base.review.verify;
    config.stages.attack.run = base.stages.attack.run;
    config.stages.attack.rounds = base.stages.attack.rounds;
    config.stages.attack.feedback = base.stages.attack.feedback;
    config.stages.attack.bypass = base.stages.attack.bypass;
    config.stages.attack.control = base.stages.attack.control;
    proof_held(&mut config, base);
    config.review.coverage = base.review.coverage;
    config.review.check = base.review.check;
    config.review.knowledge |= base.review.knowledge;
    config.review.impact |= base.review.impact;
    config.stages.attack.coverage = base.stages.attack.coverage;
    type Lost = fn(&str, &str) -> usize;
    let files = base_texts
        .overlays
        .iter()
        .map(|(path, text)| {
            let lost: Lost = overlay_lost;
            (path, text, head_texts.overlays.get(path), lost)
        })
        .chain(base_texts.rubrics.iter().map(|(path, text)| {
            let lost: Lost = lines_lost;
            (path, text, head_texts.rubrics.get(path), lost)
        }));
    for (path, before, after, lost) in files {
        if after.is_none_or(|after| lost(before, after) > 0) {
            config.at_base.insert(path.clone(), before.clone());
        }
    }
    if let Some((path, before)) = &base_texts.threat_model {
        let after = head_texts
            .threat_model
            .as_ref()
            .map_or("", |(_, text)| text.as_str());
        let mut said = Vec::new();
        threat_model_loosened(path, before, after, &mut said);
        if !said.is_empty() {
            config.at_base.insert(path.clone(), before.clone());
        }
    }
    config
}

/// Where a project keeps its guarding files: the folders of its overlays
/// and rubrics, and its threat model.
pub fn places(root: &Path) -> [String; 3] {
    let dir = crate::folder::dir(root);
    [
        format!("{dir}/reviewers"),
        format!("{dir}/rubrics"),
        format!("{dir}/threat-model.md"),
    ]
}

/// Which guarding file a path is, when it is one.
enum Kind {
    Overlay,
    Rubric,
    ThreatModel,
}

fn kind_of(path: &str, [reviewers, rubrics, threat_model]: &[String; 3]) -> Option<Kind> {
    let directly_in = |folder: &str, suffix: &str| {
        path.strip_prefix(folder)
            .and_then(|rest| rest.strip_prefix('/'))
            .is_some_and(|name| !name.contains('/') && name.ends_with(suffix))
    };
    if path == threat_model {
        Some(Kind::ThreatModel)
    } else if directly_in(reviewers, ".overlay.md") {
        Some(Kind::Overlay)
    } else if directly_in(rubrics, ".json") {
        Some(Kind::Rubric)
    } else {
        None
    }
}

/// The guarding files among `paths`, each read by `read`: one that does
/// not read, or past the caps, is left out and counted.
fn gathered(root: &Path, paths: Vec<String>, read: &dyn Fn(&str) -> Option<String>) -> Texts {
    let places = places(root);
    let mut texts = Texts::default();
    let mut taken = 0;
    for path in paths {
        let Some(kind) = kind_of(&path, &places) else {
            continue;
        };
        if taken == MOST_FILES {
            texts.left_out += 1;
            continue;
        }
        let Some(text) = read(&path) else {
            texts.left_out += 1;
            continue;
        };
        taken += 1;
        match kind {
            Kind::Overlay => {
                texts.overlays.insert(path, text);
            }
            Kind::Rubric => {
                texts.rubrics.insert(path, text);
            }
            Kind::ThreatModel => texts.threat_model = Some((path, text)),
        }
    }
    texts
}

/// The guarding files `commit` holds.
pub fn at(root: &Path, commit: &str) -> Result<Texts, String> {
    let paths = crate::git::files_at(root, commit, &places(root)).map_err(|err| err.to_string())?;
    Ok(gathered(root, paths, &|path| {
        crate::git::text_at(root, commit, path, MOST_BYTES)
            .ok()
            .flatten()
    }))
}

/// The guarding files of the checkout as it stands, never through a link
/// out of it.
pub fn here(root: &Path) -> Texts {
    let [reviewers, rubrics, threat_model] = places(root);
    let mut paths = Vec::new();
    for folder in [&reviewers, &rubrics] {
        let Ok(at) = crate::fsguard::resolve(root, folder) else {
            continue;
        };
        let mut names: Vec<String> = std::fs::read_dir(at)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|entry| entry.file_name().into_string().ok())
            .collect();
        names.sort();
        // A folder of thousands is never listed whole.
        names.truncate(MOST_FILES * 4);
        paths.extend(names.into_iter().map(|name| format!("{folder}/{name}")));
    }
    if root.join(&threat_model).symlink_metadata().is_ok() {
        paths.push(threat_model);
    }
    gathered(root, paths, &|path| {
        crate::review::text_in(root, path, MOST_BYTES, "guarding file")
            .ok()
            .flatten()
    })
}

#[cfg(test)]
#[path = "weakens_tests.rs"]
mod tests;
