//! What of a change was looked at: a cell per risky spot, a surface and a
//! class of hole, seeded by code from the lines the diff adds that reach a
//! sink, the item's boundary or abuse cases, and the surfaces and boundaries
//! the threat model names. A cell is closed only by something devflow
//! checked: a confirmed exploit, a blocking finding whose quote is at HEAD,
//! an exploit green beside a control at HEAD. Anything else leaves it open.
//! Pure but for [`of_change`], [`read`] and [`write`].

use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::config::{Config, Severity, Verify};
use crate::covered::Said;
use crate::scale::Reached;

/// A run's cells, beside its report.
pub const COVERAGE: &str = "coverage.json";
/// The schema `coverage.json` follows.
pub const SCHEMA: &str = include_str!("../../../flow/schemas/devflow-coverage.schema.json");
/// The most cells that must be closed, and the most in all.
pub const MOST_MANDATORY: usize = 60;
pub const MOST_CELLS: usize = 200;
/// The most a coverage.json may weigh.
pub(crate) const MOST_BYTES: u64 = 1024 * 1024;
/// The shortest reason a cell does not apply.
pub const SHORTEST_REASON: usize = 20;
/// The most leads of earlier attacks that become cells.
const MOST_LEADS: usize = 10;
/// The most exploits a cell keeps as tried on it.
const MOST_TRIED: usize = 20;
/// How many attacks may leave a cell open before it is the person's.
pub const STALLED: u32 = 2;
/// The most open cells a report names.
pub const MOST_NAMED: usize = 10;

/// Where a cell came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    Diff,
    Abuse,
    ThreatModel,
    Impact,
    Pivot,
}

/// What became of a cell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Open,
    Clean,
    Vulnerable,
    NotApplicable,
    Waived,
    Stalled,
}

/// One surface and one class of hole, and the role it is asked of.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cell {
    pub id: String,
    /// `path@hunk-start`, `path`, or `item` for the change as a whole.
    pub surface: String,
    /// The files the surface is in.
    pub files: Vec<String>,
    /// Its lines at HEAD, for a hunk's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lines: Option<(u64, u64)>,
    pub class: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    pub source: Source,
    /// Whether its class can reach a severity in `review.block_on`.
    pub mandatory: bool,
    pub state: State,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Who closed it: `review`, `attack` or `person`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<String>,
    /// How many attacks left it open.
    #[serde(default)]
    pub rounds: u32,
    /// The exploits that ran on its surface, in this attack and before.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tried: Vec<Tried>,
    /// The review it was closed or left in, when a re-review carried it: its
    /// files did not change since.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
}

/// An exploit that ran on a cell's surface, by its attack and hypothesis,
/// and the class it was tried with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tried {
    pub at: String,
    pub class: String,
}

/// A run's cells, and how many its caps left out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Coverage {
    pub version: u32,
    pub cells: Vec<Cell>,
    pub left_out: usize,
    /// The files of the change.
    #[serde(default)]
    pub files: Vec<String>,
    /// Whether the attack stage is due on the change: then a citation
    /// cleans no cell whose class can reach `high`.
    #[serde(default)]
    pub attacked: bool,
    /// What each answer said of the cells.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub said: Vec<Said>,
}

/// What a change's cells are seeded from.
pub struct Seeds<'a> {
    pub diff: &'a str,
    pub files: &'a [String],
    /// Whether the item crosses a trust boundary or names an abuse case.
    pub boundary: bool,
    pub threat_model: Option<&'a str>,
    /// The project's roles (`security.actors`).
    pub actors: &'a [String],
    pub block_on: &'a [Severity],
}

/// The classes asked of each role.
const BY_ACTOR: [&str; 3] = ["authz", "authn", "mass-assignment"];
/// The classes a trust boundary is asked for.
const BOUNDARY: [&str; 2] = ["authz", "authn"];
/// Classes one kind of sink holds: a hole of one closes a cell of another.
const KIN: [&[&str]; 4] = [
    &["sqli", "nosqli"],
    &["ssrf", "open-redirect"],
    &["xss", "ssti"],
    &["crypto", "secrets"],
];

/// The class a line that reaches a sink is asked for.
fn class_of(reached: &Reached) -> &'static str {
    let code = &reached.code;
    match reached.sink.kind {
        "command" => "command-injection",
        "query" => "sqli",
        "path" => "traversal",
        "fetch" => "ssrf",
        "deserialize" => "deserialization",
        "template" if code.contains("render_template_string") || code.contains("Template(") => {
            "ssti"
        }
        "template" => "xss",
        "crypto" => "crypto",
        _ => "secrets",
    }
}

/// The worst a hole of a class does.
pub fn worst(class: &str) -> Severity {
    match crate::attack_report::family(class).as_str() {
        "logging" | "open-redirect" => Severity::Medium,
        "traversal" | "ssrf" | "xss" | "crypto" | "mass-assignment" | "csrf" | "dos" | "redos"
        | "race" | "transport" | "info-disclosure" => Severity::High,
        _ => Severity::Critical,
    }
}

/// Whether a class can reach a severity the review holds on.
fn reaches(class: &str, block_on: &[Severity]) -> bool {
    // Worst first: what a class can be is its worst and all after it.
    block_on.iter().any(|one| *one >= worst(class))
}

/// Whether a hole of class `said` is what a cell of `class` asks.
pub fn same_class(class: &str, said: &str) -> bool {
    if said.trim().is_empty() {
        return false;
    }
    let (class, said) = (
        crate::attack_report::family(class),
        crate::attack_report::family(said),
    );
    class == said
        || KIN
            .iter()
            .any(|kin| kin.contains(&class.as_str()) && kin.contains(&said.as_str()))
}

/// A cell's id: its surface, class and actor, the same on every run.
pub fn id_of(surface: &str, class: &str, actor: Option<&str>) -> String {
    use sha2::{Digest, Sha256};
    let said = json!([surface, class, actor]).to_string();
    format!("{:x}", Sha256::digest(said.as_bytes()))[..12].to_owned()
}

/// Where a cell is: its surface, the files it is in and its lines.
struct Spot<'a> {
    surface: String,
    files: &'a [String],
    lines: Option<(u64, u64)>,
}

/// The cells being gathered, each once.
struct Gathered<'a> {
    seeds: &'a Seeds<'a>,
    cells: Vec<Cell>,
}

impl Gathered<'_> {
    fn add(&mut self, spot: &Spot, class: &str, source: Source) {
        let roles: Vec<Option<&String>> =
            if BY_ACTOR.contains(&class) && !self.seeds.actors.is_empty() {
                self.seeds.actors.iter().map(Some).collect()
            } else {
                vec![None]
            };
        for actor in roles {
            let id = id_of(&spot.surface, class, actor.map(String::as_str));
            if self.cells.iter().any(|cell| cell.id == id) {
                continue;
            }
            self.cells.push(Cell {
                id,
                surface: spot.surface.clone(),
                files: spot.files.to_vec(),
                lines: spot.lines,
                class: class.to_owned(),
                actor: actor.cloned(),
                source,
                mandatory: reaches(class, self.seeds.block_on),
                state: State::Open,
                evidence: None,
                reason: None,
                by: None,
                rounds: 0,
                tried: Vec::new(),
                from: None,
            });
        }
    }
}

/// The files of a change its threat model names: under a `Surfaces`
/// heading by a `paths:` glob, under a heading that says a boundary by the
/// file's path.
fn named_by<'a>(threat_model: &str, files: &'a [String]) -> Vec<&'a String> {
    let mut heading = String::new();
    let mut named: Vec<&String> = Vec::new();
    for line in threat_model.lines().map(str::trim) {
        if line.starts_with('#') {
            heading = line.trim_start_matches('#').trim().to_ascii_lowercase();
            continue;
        }
        let globs: Vec<&str> = if heading.starts_with("surface") {
            line.split_once("paths:")
                .map_or("", |(_, said)| said)
                .split([',', ' ', '[', ']'])
                .map(|glob| glob.trim_matches(['`', '"', '\'']))
                .filter(|glob| !glob.is_empty())
                .collect()
        } else {
            Vec::new()
        };
        let boundary = heading.contains("boundar");
        for file in files {
            let hit = globs.iter().any(|glob| crate::scale::matches(glob, file))
                || (boundary && names_path(line, file));
            if hit && !named.contains(&file) {
                named.push(file);
            }
        }
    }
    named
}

/// Whether a line names a path whole: `src/a.rs:12`, never `lib/src/a.rs`.
fn names_path(line: &str, path: &str) -> bool {
    let part = |ch: char| ch.is_alphanumeric() || matches!(ch, '/' | '_' | '-' | '.');
    line.match_indices(path).any(|(at, _)| {
        let after = line[at + path.len()..].trim_start_matches('.');
        !line[..at].ends_with(part) && !after.starts_with(part)
    })
}

/// The cells of a change, all open: its hunks' first, then the item's
/// boundary, then what the threat model names. Past [`MOST_MANDATORY`] or
/// [`MOST_CELLS`], the rest are counted, never kept.
pub fn seeded(seeds: &Seeds) -> Coverage {
    let mut gathered = Gathered {
        seeds,
        cells: Vec::new(),
    };
    for reached in crate::scale::sinks_in(seeds.diff) {
        let file = &reached.sink.file;
        gathered.add(
            &Spot {
                surface: format!("{file}@{}", reached.hunk.0),
                files: std::slice::from_ref(file),
                lines: Some(reached.hunk),
            },
            class_of(&reached),
            Source::Diff,
        );
    }
    if seeds.boundary {
        for class in BOUNDARY {
            let spot = Spot {
                surface: "item".to_owned(),
                files: seeds.files,
                lines: None,
            };
            gathered.add(&spot, class, Source::Abuse);
        }
    }
    for file in named_by(seeds.threat_model.unwrap_or_default(), seeds.files) {
        for class in BOUNDARY {
            let spot = Spot {
                surface: file.clone(),
                files: std::slice::from_ref(file),
                lines: None,
            };
            gathered.add(&spot, class, Source::ThreatModel);
        }
    }
    capped(gathered.cells, seeds.files)
}

/// A cell for each file outside the change that calls into it: worth a
/// look, never asked for, since the call is a lead a pattern found.
pub fn reached(coverage: &mut Coverage, callers: &[&str], actors: &[String]) {
    let seeds = Seeds {
        diff: "",
        files: &[],
        boundary: false,
        threat_model: None,
        actors,
        block_on: &[],
    };
    let mut gathered = Gathered {
        seeds: &seeds,
        cells: Vec::new(),
    };
    for file in callers {
        let spot = Spot {
            surface: (*file).to_owned(),
            files: &[(*file).to_owned()],
            lines: None,
        };
        gathered.add(&spot, "authz", Source::Impact);
    }
    for cell in gathered.cells {
        if coverage.cells.len() < MOST_CELLS && !coverage.cells.iter().any(|one| one.id == cell.id)
        {
            coverage.cells.push(cell);
        }
    }
}

fn capped(cells: Vec<Cell>, files: &[String]) -> Coverage {
    let all = cells.len();
    let mut mandatory = 0;
    let mut kept: Vec<Cell> = Vec::new();
    for cell in cells {
        mandatory += usize::from(cell.mandatory);
        if kept.len() < MOST_CELLS && (!cell.mandatory || mandatory <= MOST_MANDATORY) {
            kept.push(cell);
        }
    }
    Coverage {
        version: 1,
        left_out: all - kept.len(),
        cells: kept,
        files: files.to_vec(),
        attacked: false,
        said: Vec::new(),
    }
}

impl Cell {
    /// Whether `file` and `line` lie in the cell's surface, a line as near
    /// as a quote may be of its finding.
    pub fn holds(&self, file: &str, line: Option<u64>) -> bool {
        self.files.iter().any(|one| one == file)
            && match (self.lines, line) {
                (None, _) => true,
                (Some((from, to)), Some(line)) => {
                    line + crate::quote::NEAR >= from && line <= to + crate::quote::NEAR
                }
                (Some(_), None) => false,
            }
    }

    /// Whether a hole at `one`'s place and of its class is what the cell
    /// asks; one of a cell asked of a role must name that role.
    fn asks(&self, one: &Value) -> bool {
        let said = |key: &str| one[key].as_str().unwrap_or_default();
        self.holds(said("file"), one["line"].as_u64())
            && same_class(&self.class, said("class"))
            && match &self.actor {
                Some(actor) => ["title", "description", "reason", "actor"]
                    .iter()
                    .any(|key| names_path(&said(key).to_lowercase(), &actor.to_lowercase())),
                None => true,
            }
    }

    /// Closes the cell as `state`, with what shows it and who did.
    fn closed(&mut self, state: State, evidence: String, by: &str) {
        self.state = state;
        self.evidence = Some(evidence);
        self.by = Some(by.to_owned());
    }

    /// Open again, but for what only the person sets and what an earlier
    /// review closed.
    fn reopened(&mut self) {
        let kept = self.from.is_some() && !matches!(self.state, State::Open | State::Stalled);
        if self.state != State::Waived && !kept {
            self.state = State::Open;
            self.evidence = None;
            self.reason = None;
            self.by = None;
        }
    }

    /// The person's to decide, once enough attacks left it open.
    fn stalls(&mut self) {
        if self.state == State::Open && self.rounds >= STALLED {
            self.state = State::Stalled;
        }
    }

    /// The same spot as `other`: a hunk that only moved is one by its file,
    /// class and role.
    fn same(&self, other: &Cell) -> bool {
        self.id == other.id
            || (self.source == other.source
                && self.files == other.files
                && self.class == other.class
                && self.actor == other.actor)
    }

    /// Closed as not applying here, only with a reason that says something.
    pub fn not_applicable(&mut self, reason: &str, by: &str) -> bool {
        let reason = reason.trim();
        if reason.chars().count() < SHORTEST_REASON {
            return false;
        }
        self.state = State::NotApplicable;
        self.reason = Some(reason.to_owned());
        self.by = Some(by.to_owned());
        true
    }

    /// Closed as clean by a reader's citation: a quote found at HEAD
    /// (`quote`, as [`crate::quote::checked`] leaves it) inside the surface.
    /// Never one an attack owes (`attacked`) whose class can reach `high`:
    /// only a run cleans it.
    pub fn cited(&mut self, file: &str, quote: &Value, attacked: bool) -> bool {
        if attacked && worst(&self.class) <= Severity::High {
            return false;
        }
        let at = match quote["result"].as_str() {
            Some("found" | "moved") => (file, quote["line"].as_u64()),
            Some("elsewhere") => (
                quote["file"].as_str().unwrap_or_default(),
                quote["line"].as_u64(),
            ),
            _ => return false,
        };
        let (Some(line), true) = (at.1, self.holds(at.0, at.1)) else {
            return false;
        };
        self.closed(State::Clean, format!("{}:{line}", at.0), "review");
        true
    }
}

/// Whether a finding's quote was found at HEAD.
fn quoted(finding: &Value) -> bool {
    matches!(
        finding["quote"]["result"].as_str(),
        Some("found" | "moved" | "elsewhere")
    )
}

/// The cells as a review's findings leave them: vulnerable where one that
/// blocks, its quote at HEAD, is on the cell's surface and of its class;
/// else as its readers' words leave it ([`crate::covered::taken`]).
pub fn reviewed(coverage: &mut Coverage, findings: &[Value], (block_on, v): (&[Severity], Verify)) {
    let attacked = coverage.attacked;
    let said = std::mem::take(&mut coverage.said);
    for cell in &mut coverage.cells {
        cell.reopened();
        let hit = findings
            .iter()
            .filter(|one| crate::findings::blocks(one, block_on, v) && quoted(one))
            .find(|one| cell.asks(one));
        if let (Some(one), State::Open) = (hit, cell.state) {
            let place = format!(
                "{}:{}",
                one["file"].as_str().unwrap_or_default(),
                one["line"]
            );
            cell.closed(State::Vulnerable, place, "review");
        }
        crate::covered::taken(cell, &said, "review", attacked);
    }
    coverage.said = said;
}

/// Whether a run refuted a hypothesis beside a control named at HEAD.
fn shown_shut(one: &Value) -> bool {
    one["status"] == "refuted"
        && one["refutation"] == "control"
        && one["ran"]["result"] == "refuted"
        && one["control"]
            .as_str()
            .is_some_and(|file| !file.trim().is_empty())
}

/// Whether a hypothesis's exploit ran to an end that says something.
fn ran(one: &Value) -> bool {
    matches!(one["ran"]["result"].as_str(), Some("confirmed" | "refuted"))
}

/// The cells as an attack's report leaves them: vulnerable where a
/// hypothesis is confirmed, clean where one's exploit ran green and names a
/// control at HEAD, in this run or in an earlier one still standing, else
/// as its attackers' words leave it. A cell left open counts one more round
/// when the attack answered, and each keeps the exploits that ran on it.
pub fn attacked(coverage: &mut Coverage, report: &Value) {
    let list =
        |key: &str| -> Vec<&Value> { report[key].as_array().into_iter().flatten().collect() };
    let answered = crate::attack::failed(report).is_none();
    let (own, before) = (list("hypotheses"), list("refuted_before"));
    let said = std::mem::take(&mut coverage.said);
    for cell in &mut coverage.cells {
        // Read again once the session's runs or a proof changed the report,
        // the round this attack counted is counted anew.
        let counted = answered
            && report["coverage"].is_object()
            && matches!(cell.state, State::Open | State::Stalled);
        let earlier = cell.rounds.saturating_sub(u32::from(counted));
        cell.rounds = earlier;
        cell.reopened();
        let run = |one: &Value| {
            let run = one["run"].as_str().or(report["run"].as_str());
            format!(
                "{}/{}",
                run.unwrap_or_default(),
                one["id"].as_str().unwrap_or_default()
            )
        };
        for one in own.iter().filter(|one| ran(one)) {
            let (file, line) = (one["file"].as_str(), one["line"].as_u64());
            let tried = Tried {
                at: run(one),
                class: crate::attack_report::family_of(one),
            };
            if cell.holds(file.unwrap_or_default(), line)
                && cell.tried.len() < MOST_TRIED
                && !cell.tried.contains(&tried)
            {
                cell.tried.push(tried);
            }
        }
        if cell.state != State::Open {
            continue;
        }
        if let Some(one) = own
            .iter()
            .find(|one| one["status"] == "confirmed" && cell.asks(one))
        {
            cell.closed(State::Vulnerable, run(one), "attack");
        } else if let Some(one) = own
            .iter()
            .filter(|one| shown_shut(one))
            .chain(before.iter().filter(|one| one["shown_by"] == "run"))
            .find(|one| cell.asks(one))
        {
            cell.closed(State::Clean, run(one), "attack");
            cell.reason = one["control"].as_str().map(str::to_owned);
        }
        crate::covered::taken(cell, &said, "attack", true);
        if cell.state == State::Open {
            cell.rounds = STALLED.min(cell.rounds + u32::from(answered));
            cell.stalls();
        }
    }
    coverage.said = said;
}

/// The leads of `earlier` as open cells that need not be closed: where an
/// attacker or a reader said to look next, and those an earlier attack was
/// given and left open.
pub fn led(coverage: &mut Coverage, earlier: &Coverage) {
    let given = earlier
        .cells
        .iter()
        .filter(|cell| cell.source == Source::Pivot && cell.state == State::Open)
        .map(|cell| (cell.surface.as_str(), cell.class.as_str()));
    let said = earlier
        .said
        .iter()
        .flat_map(|said| &said.pivots)
        .map(|pivot| (pivot.surface.as_str(), pivot.class.as_str()));
    let mut had = coverage
        .cells
        .iter()
        .filter(|cell| cell.source == Source::Pivot)
        .count();
    for (surface, class) in said.chain(given) {
        let id = id_of(surface, class, None);
        if had >= MOST_LEADS
            || coverage.cells.len() >= MOST_CELLS
            || coverage.cells.iter().any(|cell| cell.id == id)
        {
            continue;
        }
        had += 1;
        coverage.cells.push(Cell {
            id,
            surface: surface.to_owned(),
            files: vec![crate::covered::file_of(surface).to_owned()],
            lines: None,
            class: class.to_owned(),
            actor: None,
            source: Source::Pivot,
            mandatory: false,
            state: State::Open,
            evidence: None,
            reason: None,
            by: None,
            rounds: 0,
            tried: Vec::new(),
            from: None,
        });
    }
}

/// How many earlier attacks left each cell open, and what ran on it,
/// carried onto the same cells. One left open by [`STALLED`] attacks is not
/// tried again.
pub fn carried(coverage: &mut Coverage, earlier: &Coverage) {
    for cell in &mut coverage.cells {
        let same = earlier
            .cells
            .iter()
            .find(|one| one.id == cell.id)
            .or_else(|| earlier.cells.iter().find(|one| one.same(cell)));
        if let Some(one) = same {
            cell.rounds = one.rounds;
            cell.tried = one.tried.clone();
            cell.stalls();
        }
    }
}

/// A re-review's cells with those of the review before it, `run`, whose
/// files the change since did not touch: as it left them.
pub fn kept_from(coverage: &mut Coverage, previous: &Coverage, run: &str) {
    coverage.attacked |= previous.attacked;
    for one in &previous.cells {
        let touched = one.files.iter().any(|file| coverage.files.contains(file));
        let had = coverage.cells.iter().any(|cell| cell.id == one.id);
        if !touched && !had && coverage.cells.len() < MOST_CELLS {
            let mut one = one.clone();
            one.from.get_or_insert_with(|| run.to_owned());
            coverage.cells.push(one);
        }
    }
}

/// A change's cells as its runs left them: closed where any closed it,
/// else stalled where one is.
pub fn standing(mut seeded: Coverage, runs: &[Coverage]) -> Coverage {
    for cell in &mut seeded.cells {
        let left = runs.iter().filter_map(|run| {
            let exact = run.cells.iter().find(|one| one.id == cell.id);
            exact.or_else(|| run.cells.iter().find(|one| one.same(cell)))
        });
        let best = left.max_by_key(|one| match one.state {
            State::Open => 0,
            State::Stalled => 1,
            _ => 2,
        });
        if let Some(one) = best {
            cell.state = one.state;
            cell.evidence = one.evidence.clone();
            cell.reason = one.reason.clone();
            cell.by = one.by.clone();
            cell.rounds = one.rounds;
        }
    }
    seeded
}

/// The files an item's body lists under `## Likely files`.
fn likely_files(body: &str) -> Vec<String> {
    body.lines()
        .map(str::trim)
        .skip_while(|line| *line != "## Likely files")
        .skip(1)
        .take_while(|line| !line.starts_with('#'))
        .filter_map(|line| line.strip_prefix("- "))
        .map(|file| file.trim_matches('`').to_owned())
        .collect()
}

/// Whether a work item crosses a trust boundary: it names an abuse case, or
/// a file it lists is a sensitive path.
pub fn crosses(body: &str, criteria: &[String], config: &Config) -> bool {
    let scale = config.review.scale.clone().unwrap_or_default();
    criteria
        .iter()
        .any(|one| one.starts_with(crate::plan::ABUSE.trim_end()))
        || likely_files(body).iter().any(|file| {
            scale
                .sensitive
                .iter()
                .any(|glob| crate::scale::matches(glob, file))
        })
}

/// The cells of a change as `config` seeds them: the item's body, the diff
/// and the project's threat model, as its BASE has it when the change
/// loosened it.
pub fn of_change(
    root: &Path,
    config: &Config,
    body: &str,
    git: crate::review::Git,
) -> Result<Coverage, String> {
    let criteria: Vec<String> = crate::criteria::criteria_in(body, &config.criteria.headings)
        .into_iter()
        .map(|one| one.text)
        .collect();
    let threat_model = crate::attack::threat_model_in(root, config)?;
    let mut cells = seeded(&Seeds {
        diff: git.diff,
        files: git.files,
        boundary: crosses(body, &criteria, config),
        threat_model: threat_model.as_deref(),
        actors: &config.security.actors,
        block_on: &config.review.block_on,
    });
    cells.attacked = crate::models::attack_on(config, git.files, git.diff);
    Ok(cells)
}

/// How many cells are in `state`.
pub fn count(coverage: &Coverage, state: State) -> usize {
    coverage
        .cells
        .iter()
        .filter(|cell| cell.state == state)
        .count()
}

/// The open cells that must be closed.
pub fn open_mandatory(coverage: &Coverage) -> Vec<&Cell> {
    coverage
        .cells
        .iter()
        .filter(|cell| cell.mandatory && matches!(cell.state, State::Open | State::Stalled))
        .collect()
}

/// A cell in a few words: its surface, class and role.
pub fn said(cell: &Cell) -> String {
    let actor = cell
        .actor
        .as_ref()
        .map_or_else(String::new, |actor| format!(" as {actor}"));
    format!("`{}` {}{actor}", cell.surface.replace('`', "'"), cell.class)
}

/// The cells in a line: `12 cells: 9 clean, 1 vulnerable, 2 open`.
pub fn line(coverage: &Coverage) -> String {
    let all = coverage.cells.len();
    let mut parts: Vec<String> = [
        (State::Clean, "clean"),
        (State::Vulnerable, "vulnerable"),
        (State::NotApplicable, "not applicable"),
        (State::Waived, "waived"),
        (State::Stalled, "stalled"),
        (State::Open, "open"),
    ]
    .into_iter()
    .map(|(state, word)| (count(coverage, state), word))
    .filter(|(count, _)| *count > 0)
    .map(|(count, word)| format!("{count} {word}"))
    .collect();
    if coverage.left_out > 0 {
        parts.push(format!("{} more past the cap", coverage.left_out));
    }
    format!(
        "{all} {}: {}",
        if all == 1 { "cell" } else { "cells" },
        parts.join(", ")
    )
}

/// What a report keeps of its cells: the line, and the open ones that must
/// be closed, [`MOST_NAMED`] by name.
pub fn summary(coverage: &Coverage) -> Value {
    let left = open_mandatory(coverage);
    let (stalled, open): (Vec<&Cell>, Vec<&Cell>) = left
        .into_iter()
        .partition(|cell| cell.state == State::Stalled);
    let named = |cells: &[&Cell]| -> Vec<String> {
        cells
            .iter()
            .take(MOST_NAMED)
            .map(|cell| said(cell))
            .collect()
    };
    json!({
        "line": line(coverage),
        "cells": coverage.cells.len(),
        "left_out": coverage.left_out,
        "open_mandatory": open.len(),
        "not_reviewed": crate::covered::not_reviewed(coverage),
        "dropped": coverage.said.iter().flat_map(|said| &said.dropped).collect::<Vec<_>>(),
        "open": named(&open),
        "stalled_mandatory": stalled.len(),
        "stalled": named(&stalled),
    })
}

/// The mandatory cells of a [`summary`] that are open, or `stalled`, as a
/// report lists them.
pub fn listed(summary: &Value, state: &str) -> Vec<String> {
    let mut said: Vec<String> = summary[state]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|one| one.as_str().map(str::to_owned))
        .collect();
    let all = summary[format!("{state}_mandatory")]
        .as_u64()
        .unwrap_or_default() as usize;
    if all > said.len() {
        said.push(format!("and {} more", all - said.len()));
    }
    said
}

/// What the gate says of a change's cells: a line for the mandatory ones
/// still open, and one for those attacks left open too often, which are the
/// person's to decide, together. [`MOST_NAMED`] of each by id.
pub fn holds(coverage: &Coverage, item: &str) -> Vec<String> {
    let (stalled, open): (Vec<&Cell>, Vec<&Cell>) = open_mandatory(coverage)
        .into_iter()
        .partition(|cell| cell.state == State::Stalled);
    let named = |cells: &[&Cell]| {
        let mut shown: Vec<String> = cells
            .iter()
            .take(MOST_NAMED)
            .map(|cell| format!("{} {}", cell.id, said(cell)))
            .collect();
        if cells.len() > MOST_NAMED {
            shown.push(format!("and {} more", cells.len() - MOST_NAMED));
        }
        shown.join("; ")
    };
    let waive = format!("devflow coverage waive {item} <id>... --reason \"<why>\"");
    let mut lines = Vec::new();
    if !open.is_empty() {
        let next = if coverage.attacked {
            "run the attack stage again (devflow-attack)"
        } else {
            "review them (devflow-review), each with the line that shows it"
        };
        lines.push(format!(
            "risky spots of the change nobody looked at: {}: {next}, or the person waives them on a terminal with `{waive}`",
            named(&open)
        ));
    }
    if !stalled.is_empty() {
        lines.push(format!(
            "risky spots {STALLED} attacks left open, not tried again: {}: hand the person this list once; they waive them on a terminal with `{waive}`, or show each shut with an exploit test of their own",
            named(&stalled)
        ));
    }
    lines
}

/// A run's cells, when it kept any devflow can read.
pub fn read(folder: &Path) -> Option<Coverage> {
    let text = crate::review::text_in(folder, COVERAGE, MOST_BYTES, "coverage")
        .ok()
        .flatten()?;
    serde_json::from_str(&text).ok()
}

/// The cells kept in the run; a change with none keeps no file.
pub fn write(folder: &Path, coverage: &Coverage) -> Result<(), String> {
    if coverage.cells.is_empty() {
        return Ok(());
    }
    let text = serde_json::to_string_pretty(coverage).map_err(|err| err.to_string())?;
    crate::fsguard::replace(folder, COVERAGE, (text + "\n").as_bytes())
        .map_err(|err| format!("{}: {err}", folder.join(COVERAGE).display()))
}

#[cfg(test)]
#[path = "coverage_tests.rs"]
mod tests;
