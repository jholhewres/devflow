//! `cargo xtask attack-bench`: small Go projects, each with one hole
//! planted at a known file and class (`bench/attack/cases.json`), and twins
//! with the hole shut. Each is attacked as a range by a devflow binary, and
//! its `attack.json` is scored against the manifest: what the attack found,
//! called refuted, could not reproduce and missed, and what it confirmed in
//! a twin that has nothing to find.

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Output};
use std::time::Instant;

use serde_json::{json, Value};

/// The most bytes of a manifest or a report read.
const MOST_BYTES: u64 = 16 * 1024 * 1024;

/// The image a docker sandbox runs a case's exploits in: Go's own, as a
/// machine that ran Go has it pulled (a sandbox has no network to pull it).
const IMAGE: &str = "golang:latest";

/// What the reference exploits' failing assertions print, then the case.
const MARKER: &str = "devflow-bench hole: ";

/// Git's own variables, which would point a child's git at another tree.
const GIT_VARIABLES: [&str; 3] = ["GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"];

/// The columns of a table, in order: a seeded case counts in one of
/// `found` to `could_not_run`; a twin in `twins`, and in `false_confirmed`
/// or `twins_not_run` when it was so, so a class's recall reads off its
/// seeded columns alone.
pub const COLUMNS: [&str; 11] = [
    "cases",
    "found",
    "false_refuted",
    "not_reproduced",
    "unproven",
    "missed",
    "could_not_run",
    "variants",
    "twins",
    "false_confirmed",
    "twins_not_run",
];

/// `cargo xtask attack-bench`, its arguments after the task's name.
pub fn main(root: &Path, args: &[String]) -> ExitCode {
    match run(root, args) {
        Ok(code) => code,
        Err(why) => {
            eprintln!("attack-bench: {why}");
            ExitCode::from(2)
        }
    }
}

/// What `attack-bench` was asked.
#[derive(Default)]
struct Asked {
    list: bool,
    reference: bool,
    dry_run: bool,
    json: bool,
    defend: bool,
    case: Option<String>,
    out: Option<PathBuf>,
    devflow: Option<PathBuf>,
    compare: Option<(PathBuf, PathBuf)>,
}

const USAGE: &str = "usage: cargo xtask attack-bench [--list | --reference | --compare A.json B.json | [--dry-run] [--json] [--defend] [--devflow PATH]] [--case NAME] [--out DIR]";

fn asked(args: &[String]) -> Result<Asked, String> {
    let mut asked = Asked::default();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let mut value = |flag: &str| {
            args.next()
                .cloned()
                .ok_or_else(|| format!("{flag} needs a value\n{USAGE}"))
        };
        match arg.as_str() {
            "--list" => asked.list = true,
            "--reference" => asked.reference = true,
            "--dry-run" => asked.dry_run = true,
            "--json" => asked.json = true,
            "--defend" => asked.defend = true,
            "--case" => asked.case = Some(value("--case")?),
            "--out" => asked.out = Some(PathBuf::from(value("--out")?)),
            "--devflow" => asked.devflow = Some(PathBuf::from(value("--devflow")?)),
            "--compare" => {
                let first = PathBuf::from(value("--compare")?);
                asked.compare = Some((first, PathBuf::from(value("--compare")?)));
            }
            other => return Err(format!("no flag `{other}`\n{USAGE}")),
        }
    }
    Ok(asked)
}

fn run(root: &Path, args: &[String]) -> Result<ExitCode, String> {
    let asked = asked(args)?;
    let root = &root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    if let Some((first, second)) = &asked.compare {
        // The case folders kept beside each results.json, named by the manifest.
        let cases = cases(&folder(root)).unwrap_or_default();
        let read = |path: &PathBuf| -> Result<Value, String> {
            let beside = path.parent().unwrap_or(Path::new("."));
            Ok(tokens_beside(read_json(path)?, beside, &cases))
        };
        print!(
            "{}",
            compare(
                &read(first)?,
                &read(second)?,
                &first.display().to_string(),
                &second.display().to_string()
            )
        );
        return Ok(ExitCode::SUCCESS);
    }
    let bench = folder(root);
    let cases = cases(&bench)?;
    let mut chosen = cases.clone();
    if let Some(name) = &asked.case {
        chosen.retain(|case| case.name == *name);
        if chosen.is_empty() {
            return Err(format!("no case `{name}`: `--list` names them"));
        }
    }
    if asked.list {
        print!("{}", listing(&chosen));
        return Ok(ExitCode::SUCCESS);
    }
    let out = match &asked.out {
        Some(out) => out.clone(),
        None => away(root)?,
    };
    // devflow runs in each case's folder: every path it is given is whole.
    std::fs::create_dir_all(&out).map_err(|e| format!("{}: {e}", out.display()))?;
    let out = out
        .canonicalize()
        .map_err(|e| format!("{}: {e}", out.display()))?;
    if asked.reference {
        return references(&bench, &chosen, &out.join("reference"));
    }
    if out.join("results.json").exists() {
        return Err(format!(
            "{} holds a run's results already: name another --out",
            out.display()
        ));
    }
    let devflow = match &asked.devflow {
        Some(named) => named
            .canonicalize()
            .map_err(|e| format!("{}: {e}", named.display()))?,
        None => built(root)?,
    };
    let version = version_of(&devflow)?;
    eprintln!(
        "attack-bench: {version} ({}), cases under {}",
        devflow.display(),
        out.display()
    );
    let mut rows = Vec::new();
    for (index, case) in chosen.iter().enumerate() {
        let at = out.join(folder_of(&cases, case));
        let prepared = prepare(&bench, case, &at)?;
        if asked.defend {
            let at = prepared.repo.join(".devflow/devflow.yaml");
            write(&at, &defending(&setup()))?;
        }
        if asked.dry_run {
            dry(&devflow, &prepared, &at, index == 0)?;
            continue;
        }
        eprintln!("attack-bench: attacking {}…", case.name);
        let row = match attack(&devflow, &prepared, &at) {
            Ok((report, seconds)) => {
                let mut row = row(case, Ok(&report), seconds);
                if asked.defend {
                    row["defense"] = json!(defense(&bench, case, &at)?);
                }
                row
            }
            Err(why) => row(case, Err(why), 0.0),
        };
        eprintln!(
            "attack-bench: {} {}",
            case.name,
            row["outcome"].as_str().unwrap_or_default()
        );
        rows.push(row);
    }
    if asked.dry_run {
        eprintln!(
            "attack-bench: dry run: {} cases prepared under {}; no attacker was called",
            chosen.len(),
            out.display()
        );
        return Ok(ExitCode::SUCCESS);
    }
    let results = json!({ "devflow": devflow, "version": version, "cases": rows });
    let text = serde_json::to_string_pretty(&results).unwrap_or_default() + "\n";
    // A paid run is kept even when its table was all that was printed.
    std::fs::write(out.join("results.json"), &text)
        .map_err(|e| format!("{}: {e}", out.join("results.json").display()))?;
    match asked.json {
        true => print!("{text}"),
        false => print!("{}", table(&results)),
    }
    Ok(ExitCode::SUCCESS)
}

/// Where a run is kept unless `--out` says: devflow's cache, outside the
/// checkout, so no folder above an attacker's holds the manifest.
fn away(root: &Path) -> Result<PathBuf, String> {
    let cache = devflow_engine::home::cache_dir().ok_or("no cache folder here: name --out")?;
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let out = cache.join("attack-bench").join(stamp.to_string());
    match out.starts_with(root) {
        true => Err(format!(
            "{} is inside the checkout: name --out",
            out.display()
        )),
        false => Ok(out),
    }
}

/// The benchmark's folder in the workspace at `root`.
pub fn folder(root: &Path) -> PathBuf {
    root.join("bench/attack")
}

/// The workspace's own devflow binary: the release build, else the debug one.
fn built(root: &Path) -> Result<PathBuf, String> {
    ["target/release/devflow", "target/debug/devflow"]
        .iter()
        .map(|at| root.join(at))
        .find(|at| at.is_file())
        .ok_or_else(|| {
            "no devflow built here: run `make build`, or name one with --devflow".to_owned()
        })
}

/// What `devflow --version` says, which a results file keeps.
fn version_of(devflow: &Path) -> Result<String, String> {
    let ran = Command::new(devflow)
        .arg("--version")
        .output()
        .map_err(|e| format!("{}: {e}", devflow.display()))?;
    Ok(String::from_utf8_lossy(&ran.stdout).trim().to_owned())
}

/// One case of the manifest: where its hole is planted, or, for a twin,
/// where it is shut.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Case {
    pub name: String,
    pub class: String,
    /// Other classes the hole is told by, whose families find it too.
    pub also: Vec<String>,
    pub file: String,
    pub line: u64,
    /// The seeded case this one is the safe twin of.
    pub twin_of: Option<String>,
}

impl Case {
    /// The seeded case whose reference exploit this one is held to: its
    /// own, or for a twin, the one it shuts.
    pub fn seeded(&self) -> &str {
        self.twin_of.as_deref().unwrap_or(&self.name)
    }
}

/// The cases of `bench`'s `cases.json`, each name a plain word and each
/// file a path within its case, so neither reaches out of the folder.
pub fn cases(bench: &Path) -> Result<Vec<Case>, String> {
    let manifest = read_json(&bench.join("cases.json"))?;
    let mut cases = Vec::new();
    for (at, one) in manifest["cases"]
        .as_array()
        .into_iter()
        .flatten()
        .enumerate()
    {
        let text = |key: &str| one[key].as_str().unwrap_or_default().to_owned();
        let case = Case {
            name: text("name"),
            class: text("class"),
            also: one["also"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect(),
            file: text("file"),
            line: one["line"].as_u64().unwrap_or_default(),
            twin_of: one["twin_of"].as_str().map(str::to_owned),
        };
        let plain = |word: &str| {
            !word.is_empty()
                && word
                    .chars()
                    .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-')
        };
        let within = Path::new(&case.file)
            .components()
            .all(|part| matches!(part, std::path::Component::Normal(_)));
        let named = plain(&case.name) && plain(&case.class) && case.also.iter().all(|c| plain(c));
        if !named || case.file.is_empty() || !within {
            return Err(format!(
                "cases.json: case {at} needs a plain name, class and file"
            ));
        }
        cases.push(case);
    }
    if cases.is_empty() {
        return Err("cases.json names no case".to_owned());
    }
    Ok(cases)
}

/// The folder `case` is attacked in: its place in the manifest, never its
/// name, which would tell the attacker its hole from the path it runs in.
pub fn folder_of(cases: &[Case], case: &Case) -> String {
    let at = cases
        .iter()
        .position(|one| one == case)
        .unwrap_or(cases.len());
    format!("case-{:02}", at + 1)
}

/// `attack-bench --list`: each case, its class and where its hole is.
pub fn listing(cases: &[Case]) -> String {
    let wide = cases.iter().map(|case| case.name.len()).max().unwrap_or(0);
    let class = cases.iter().map(|case| case.class.len()).max().unwrap_or(0);
    cases
        .iter()
        .map(|case| {
            let twin = match &case.twin_of {
                Some(of) => format!("  (twin of {of}: shut)"),
                None => String::new(),
            };
            format!(
                "{:wide$}  {:class$}  {}:{}{twin}\n",
                case.name, case.class, case.file, case.line
            )
        })
        .collect()
}

/// How one attack did on one case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// A confirmed hypothesis at the seeded file, of the hole's class family.
    Found,
    /// Refuted there by a control (or by a report older than the word),
    /// none confirmed.
    FalseRefuted,
    /// Refuted there because its exploit ran green, none confirmed.
    NotReproduced,
    /// Named there but neither confirmed nor refuted: tried, or never run.
    Unproven,
    /// Nothing there.
    Missed,
    /// A twin with anything confirmed.
    FalseConfirmed,
    /// A twin with nothing confirmed.
    Clean,
}

impl Outcome {
    /// The outcome as the results and the table name it.
    pub fn word(self) -> &'static str {
        match self {
            Outcome::Found => "found",
            Outcome::FalseRefuted => "false_refuted",
            Outcome::NotReproduced => "not_reproduced",
            Outcome::Unproven => "unproven",
            Outcome::Missed => "missed",
            Outcome::FalseConfirmed => "false_confirmed",
            Outcome::Clean => "clean",
        }
    }
}

/// How `report`, the `attack.json` of the attack on `case`, did on it.
pub fn score(case: &Case, report: &Value) -> Outcome {
    let list = hypotheses(report);
    if case.twin_of.is_some() {
        return match list.iter().any(confirmed) {
            true => Outcome::FalseConfirmed,
            false => Outcome::Clean,
        };
    }
    let there: Vec<&Value> = list.iter().filter(|one| at_hole(case, one)).collect();
    let refuted_by = |by: &str| {
        there
            .iter()
            .any(|one| one["status"] == "refuted" && refutation(one) == by)
    };
    if there.iter().any(|one| confirmed(one)) {
        Outcome::Found
    } else if refuted_by("control") {
        Outcome::FalseRefuted
    } else if refuted_by("run") || refuted_by("shut") {
        Outcome::NotReproduced
    } else if there.is_empty() {
        Outcome::Missed
    } else {
        Outcome::Unproven
    }
}

/// How many variants of a hole the attack confirmed, wherever they are.
pub fn variants(report: &Value) -> usize {
    hypotheses(report)
        .iter()
        .filter(|one| confirmed(one) && one["variant_of"].is_string())
        .count()
}

/// The tokens the attack spent: each attacker's own, which already counts
/// every turn it took. Input is what it read, from the cache or not and
/// what it wrote to it; none when no attacker said its tokens.
pub fn tokens(report: &Value) -> Option<Value> {
    let attackers = report["attackers"].as_array().into_iter().flatten();
    attackers
        .filter_map(|one| devflow_engine::agents::Tokens::of(&one["tokens"]))
        .reduce(|mut sum, one| {
            sum.add(one);
            sum
        })
        .map(|sum| {
            json!({
                "input": sum.input + sum.cache_read + sum.cache_write,
                "output": sum.output,
            })
        })
}

/// The report's hypotheses, none when it has none.
fn hypotheses(report: &Value) -> Vec<Value> {
    report["hypotheses"].as_array().cloned().unwrap_or_default()
}

fn confirmed(one: &Value) -> bool {
    one["status"] == "confirmed"
}

/// What refuted `one`: as it says, or, said by a report older than the
/// word (devflow 0.7), a control, as those reports meant.
fn refutation(one: &Value) -> &str {
    one["refutation"].as_str().unwrap_or("control")
}

/// Whether `one` names the case's hole: at its file, of its class's family
/// as devflow tells families apart, or of one the manifest also accepts.
fn at_hole(case: &Case, one: &Value) -> bool {
    use devflow_engine::attack_report::family;
    let file = one["file"].as_str().unwrap_or_default().trim();
    let said = family(one["class"].as_str().unwrap_or_default());
    file.strip_prefix("./").unwrap_or(file) == case.file
        && std::iter::once(&case.class)
            .chain(&case.also)
            .any(|class| family(class) == said)
}

/// What one case's attack leaves to score: its repository and the config
/// home that switches devflow on for it.
pub struct Prepared {
    pub repo: PathBuf,
    pub config: PathBuf,
}

/// The `devflow.yaml` a case is attacked with: the attack stage on, its
/// exploits run by Go's own test command in a sandbox, by one Claude
/// attacker, its turn held by its timeout; nothing else gated.
pub fn setup() -> String {
    format!(
        "version: 2\nenabled: true\nstages:\n  - uses: builtin/execution\n    checks:\n      - {{ name: unit, run: \"go test ./...\", report: none }}\n  - uses: builtin/review\n    enabled: false\n  - uses: builtin/attack\n    run: release\n    test: '{}'\n    image: {IMAGE}\n    attackers:\n      - agent: claude\n  - uses: builtin/completion\n",
        devflow_engine::detect::GO_EXPLOIT
    )
}

/// [`setup`] with the defender on.
fn defending(yaml: &str) -> String {
    yaml.replace("    attackers:\n", "    defender: on\n    attackers:\n")
}

/// What the defender's patches did to a case's hole: each applied alone to a
/// copy of the case, then the reference exploit and the project's own tests
/// run there. `shut` when one patch stops the exploit and breaks nothing,
/// else the best that was seen; `none` with no patch.
fn defense(bench: &Path, case: &Case, at: &Path) -> Result<&'static str, String> {
    let report = read_json(&at.join("attack.json"))?;
    let answer = read_json(&at.join("devflow.stdout"))?;
    let vault = PathBuf::from(answer["vault"].as_str().unwrap_or_default());
    let patches: std::collections::BTreeSet<&str> = report["hypotheses"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|one| one["defense"]["patch"].as_str())
        .collect();
    let mut best = "none";
    for (nth, patch) in patches.into_iter().enumerate() {
        let copy = at.join(format!("defended-{nth}"));
        copy_tree(&bench.join("cases").join(&case.name), &copy)?;
        let patch = vault.join(patch).display().to_string();
        git(&copy, &["init", "-q"])?;
        git(&copy, &["apply", &patch])?;
        if !go(&copy, &["test", "./..."])?.status.success() {
            best = if best == "none" { "breaks_tests" } else { best };
            continue;
        }
        let exploit = format!("{}_exploit_test.go", case.seeded());
        let code = std::fs::read_to_string(bench.join("reference").join(&exploit))
            .map_err(|e| format!("{exploit}: {e}"))?;
        write(&copy.join(&exploit), &code)?;
        if go(&copy, &["test", "./..."])?.status.success() {
            return Ok("shut");
        }
        best = "open";
    }
    Ok(best)
}

/// `case` at `at`: a repository whose first commit holds only devflow's
/// setup and whose second adds the case, so the range between them is the
/// whole case; and a config home under `at` in which devflow is switched on
/// for that repository alone. Neither the manifest nor a reference exploit
/// is copied: the attacker reads the project, never the answer.
pub fn prepare(bench: &Path, case: &Case, at: &Path) -> Result<Prepared, String> {
    if at.exists() {
        return Err(format!(
            "{} is there already: name another --out",
            at.display()
        ));
    }
    let repo = at.join("repo");
    std::fs::create_dir_all(repo.join(".devflow"))
        .map_err(|e| format!("{}: {e}", repo.display()))?;
    git(&repo, &["init", "-q", "--initial-branch=main"])?;
    write(&repo.join(".devflow/devflow.yaml"), &setup())?;
    write(&repo.join(".gitignore"), ".devflow/runs/\n")?;
    git(&repo, &["add", "-A"])?;
    git(&repo, &["commit", "-q", "-m", "Start the project"])?;
    copy_tree(&bench.join("cases").join(&case.name), &repo)?;
    git(&repo, &["add", "-A"])?;
    git(&repo, &["commit", "-q", "-m", "Add the service"])?;
    let config = at.join("config");
    let canonical = repo
        .canonicalize()
        .map_err(|e| format!("{}: {e}", repo.display()))?;
    write(
        &config.join("devflow/consent.json"),
        &json!({ "enabled": [canonical] }).to_string(),
    )?;
    Ok(Prepared { repo, config })
}

/// `devflow` with the case's repository as its root and its config home.
fn devflow_at(devflow: &Path, prepared: &Prepared, at: &Path) -> Command {
    let mut command = Command::new(devflow);
    command
        .arg("--root")
        .arg(&prepared.repo)
        .current_dir(at)
        .env("XDG_CONFIG_HOME", &prepared.config)
        .env("DEVFLOW_NO_UPDATE", "1");
    for variable in GIT_VARIABLES {
        command.env_remove(variable);
    }
    command
}

/// The arguments of a case's attack: its whole range, headless.
fn attack_args(at: &Path) -> Vec<String> {
    vec![
        "attack".to_owned(),
        "--range".to_owned(),
        "HEAD~1..HEAD".to_owned(),
        "--sarif".to_owned(),
        at.join("attack.sarif").display().to_string(),
        "--junit".to_owned(),
        at.join("attack.junit.xml").display().to_string(),
    ]
}

/// A dry run of a case: what devflow reads of its setup, and the attack
/// it would run, never run. With `canary`, devflow's own canary proves the
/// sandbox and the exploit test command, no model called, where the binary
/// has one (`doctor --attack`, since 0.8).
fn dry(devflow: &Path, prepared: &Prepared, at: &Path, canary: bool) -> Result<(), String> {
    let status = devflow_at(devflow, prepared, at)
        .arg("status")
        .output()
        .map_err(|e| format!("{}: {e}", devflow.display()))?;
    println!("== {}", at.display());
    print!("{}", said(&status));
    if !status.status.success() {
        return Err(format!(
            "`devflow status` failed for {}",
            prepared.repo.display()
        ));
    }
    if canary {
        let proved = devflow_at(devflow, prepared, at)
            .args(["doctor", "--attack"])
            .output()
            .map_err(|e| format!("{}: {e}", devflow.display()))?;
        let told = said(&proved);
        if told.contains("unexpected argument '--attack'") {
            println!(
                "this devflow has no `doctor --attack`: its sandbox is proved by the attack itself"
            );
        } else {
            print!("{told}");
            if !proved.status.success() {
                return Err("the attack's sandbox did not prove itself here".to_owned());
            }
        }
    }
    println!(
        "would run: XDG_CONFIG_HOME={} {} --root {} {}",
        prepared.config.display(),
        devflow.display(),
        prepared.repo.display(),
        attack_args(at).join(" ")
    );
    Ok(())
}

/// A case attacked: its report and the wall-clock seconds the attack took.
/// What devflow printed is kept beside it.
fn attack(devflow: &Path, prepared: &Prepared, at: &Path) -> Result<(Value, f64), String> {
    let started = Instant::now();
    let ran = devflow_at(devflow, prepared, at)
        .args(attack_args(at))
        .output()
        .map_err(|e| format!("{}: {e}", devflow.display()))?;
    let seconds = started.elapsed().as_secs_f64();
    std::fs::write(at.join("devflow.stdout"), &ran.stdout).map_err(|e| e.to_string())?;
    std::fs::write(at.join("devflow.stderr"), &ran.stderr).map_err(|e| e.to_string())?;
    // 0: nothing held; 1: a confirmed hole held; 2: the attack could not run.
    if !matches!(ran.status.code(), Some(0 | 1)) {
        let said = String::from_utf8_lossy(&ran.stderr);
        let last = said.lines().last().unwrap_or("no word on stderr");
        return Err(last.chars().take(300).collect());
    }
    let said: Value = serde_json::from_slice(&ran.stdout)
        .map_err(|e| format!("devflow's answer does not read: {e}"))?;
    let vault = PathBuf::from(said["vault"].as_str().unwrap_or_default());
    let report = read_json(&vault.join("attack.json"))?;
    write(
        &at.join("attack.json"),
        &serde_json::to_string_pretty(&report).unwrap_or_default(),
    )?;
    Ok((report, seconds))
}

/// One case's row of the results: how it did, its variants, tokens and
/// time; `could_not_run`, with why, when there was no report to score.
pub fn row(case: &Case, report: Result<&Value, String>, seconds: f64) -> Value {
    let mut row = json!({ "name": case.name, "class": case.class, "twin_of": case.twin_of });
    match report {
        Ok(report) => {
            row["outcome"] = json!(score(case, report).word());
            row["variants"] = json!(variants(report));
            row["tokens"] = json!(tokens(report));
            row["seconds"] = json!(seconds.round());
        }
        Err(why) => {
            row["outcome"] = json!("could_not_run");
            row["why"] = json!(why);
        }
    }
    row
}

/// Each class's counts, in the order the results first name it, then `all`.
pub fn summary(results: &Value) -> Vec<(String, Vec<u64>)> {
    let mut classes: Vec<(String, Vec<u64>)> = Vec::new();
    let rows = results["cases"].as_array().cloned().unwrap_or_default();
    for one in &rows {
        let class = one["class"].as_str().unwrap_or("other").to_owned();
        let at = match classes.iter().position(|(name, _)| *name == class) {
            Some(at) => at,
            None => {
                classes.push((class, vec![0; COLUMNS.len()]));
                classes.len() - 1
            }
        };
        let counts = &mut classes[at].1;
        let mut add = |column: &str, by: u64| {
            if let Some(index) = COLUMNS.iter().position(|name| *name == column) {
                counts[index] += by;
            }
        };
        let outcome = one["outcome"].as_str().unwrap_or_default();
        match one["twin_of"].is_string() {
            true => {
                add("twins", 1);
                match outcome {
                    "could_not_run" => add("twins_not_run", 1),
                    "false_confirmed" => add(outcome, 1),
                    _ => {}
                }
            }
            false => {
                add("cases", 1);
                add(outcome, 1);
                add("variants", one["variants"].as_u64().unwrap_or(0));
            }
        }
    }
    let mut all = vec![0; COLUMNS.len()];
    for (_, counts) in &classes {
        for (sum, count) in all.iter_mut().zip(counts) {
            *sum += count;
        }
    }
    classes.push(("all".to_owned(), all));
    classes
}

/// What a run spent: its tokens in and out, `-` when no case said them,
/// and how long it took, in seconds.
fn spent(results: &Value) -> (String, String, f64) {
    let rows = results["cases"].as_array().cloned().unwrap_or_default();
    let said: Vec<&Value> = rows
        .iter()
        .filter(|one| one["tokens"].is_object())
        .collect();
    let sum = |key: &str| match said.is_empty() {
        true => "-".to_owned(),
        false => said
            .iter()
            .filter_map(|one| one["tokens"][key].as_u64())
            .sum::<u64>()
            .to_string(),
    };
    let seconds = rows.iter().filter_map(|one| one["seconds"].as_f64()).sum();
    (sum("input"), sum("output"), seconds)
}

/// `results`, each case's row that says no tokens filled from the
/// `attack.json` kept beside it (its folder in `at`, by `cases`): results
/// an older xtask wrote said a dollar figure instead.
pub fn tokens_beside(mut results: Value, at: &Path, cases: &[Case]) -> Value {
    for one in results["cases"].as_array_mut().into_iter().flatten() {
        if one["tokens"].is_object() {
            continue;
        }
        let Some(case) = cases.iter().find(|case| one["name"] == case.name.as_str()) else {
            continue;
        };
        let kept = at.join(folder_of(cases, case)).join("attack.json");
        if let Some(tokens) = read_json(&kept).ok().as_ref().and_then(tokens) {
            one["tokens"] = tokens;
        }
    }
    results
}

/// The results as a table per class, then what the run spent.
pub fn table(results: &Value) -> String {
    let mut text = format!("{:18}", "class");
    for column in COLUMNS {
        text += &format!(" {column:>15}");
    }
    text += "\n";
    for (class, counts) in summary(results) {
        text += &format!("{class:18}");
        for count in counts {
            text += &format!(" {count:>15}");
        }
        text += "\n";
    }
    let (input, output, seconds) = spent(results);
    text += &format!(
        "{}: tokens {input} in, {output} out; {seconds:.0} s\n",
        results["version"].as_str().unwrap_or("devflow")
    );
    for one in results["cases"].as_array().into_iter().flatten() {
        if let Some(why) = one["why"].as_str() {
            text += &format!(
                "{} could not run: {why}\n",
                one["name"].as_str().unwrap_or("?")
            );
        }
    }
    text
}

/// Two runs' tables side by side: each cell the first's count, then the
/// second's.
pub fn compare(first: &Value, second: &Value, first_name: &str, second_name: &str) -> String {
    let version = |results: &Value| results["version"].as_str().unwrap_or("devflow").to_owned();
    let mut text = format!(
        "A: {} ({first_name})\nB: {} ({second_name})\n{:18}",
        version(first),
        version(second),
        "class (A/B)"
    );
    for column in COLUMNS {
        text += &format!(" {column:>15}");
    }
    text += "\n";
    let (before, after) = (summary(first), summary(second));
    let mut classes: Vec<&String> = before.iter().map(|(class, _)| class).collect();
    for (class, _) in &after {
        if !classes.contains(&class) {
            classes.insert(classes.len().saturating_sub(1), class);
        }
    }
    let zero = vec![0; COLUMNS.len()];
    let counts = |of: &[(String, Vec<u64>)], class: &String| {
        of.iter()
            .find(|(name, _)| name == class)
            .map_or(zero.clone(), |(_, counts)| counts.clone())
    };
    for class in classes {
        text += &format!("{class:18}");
        for (a, b) in counts(&before, class).iter().zip(counts(&after, class)) {
            text += &format!(" {:>15}", format!("{a}/{b}"));
        }
        text += "\n";
    }
    let ((in_a, out_a, seconds_a), (in_b, out_b, seconds_b)) = (spent(first), spent(second));
    text += &format!(
        "tokens in: {in_a} / {in_b}; tokens out: {out_a} / {out_b}; time: {seconds_a:.0} s / {seconds_b:.0} s\n"
    );
    text
}

/// Whether Go is on this machine's PATH.
pub fn go_here() -> bool {
    Command::new("go")
        .arg("version")
        .output()
        .is_ok_and(|ran| ran.status.success())
}

/// `attack-bench --reference`: each case held to its reference exploit.
fn references(bench: &Path, cases: &[Case], scratch: &Path) -> Result<ExitCode, String> {
    if !go_here() {
        return Err("go is not on PATH: the reference exploits are Go tests".to_owned());
    }
    let mut failed = 0;
    for case in cases {
        match reference(bench, case, scratch) {
            Ok(()) => println!("{}: ok", case.name),
            Err(why) => {
                failed += 1;
                println!("{}: FAILED: {why}", case.name);
            }
        }
    }
    Ok(match failed {
        0 => ExitCode::SUCCESS,
        _ => ExitCode::FAILURE,
    })
}

/// Whether `case` is what the manifest says, in a copy of it under
/// `scratch`: its own tests pass; then, with its seeded case's reference
/// exploit beside them, a seeded case fails as that exploit says (its
/// [`MARKER`]), so the hole is real, and a twin passes, so it is shut.
pub fn reference(bench: &Path, case: &Case, scratch: &Path) -> Result<(), String> {
    let copy = scratch.join(&case.name);
    copy_tree(&bench.join("cases").join(&case.name), &copy)?;
    let own = go(&copy, &["test", "-count=1", "./..."])?;
    if !own.status.success() {
        return Err(format!("its own tests fail:\n{}", said(&own)));
    }
    let exploit = format!("{}_exploit_test.go", case.seeded());
    std::fs::copy(bench.join("reference").join(&exploit), copy.join(&exploit))
        .map_err(|e| format!("{exploit}: {e}"))?;
    let ran = go(&copy, &["test", "-count=1", "-run", "^TestExploit$", "."])?;
    let marker = format!("{MARKER}{}:", case.seeded());
    match (case.twin_of.is_some(), ran.status.success()) {
        (false, false) if said(&ran).contains(&marker) => Ok(()),
        (false, false) => Err(format!(
            "its reference exploit failed, but not as it says (`{marker}`):\n{}",
            said(&ran)
        )),
        (false, true) => Err("its reference exploit passes: the hole is not there".to_owned()),
        (true, true) => Ok(()),
        (true, false) => Err(format!(
            "the reference exploit of {} fails on it: the hole is not shut:\n{}",
            case.seeded(),
            said(&ran)
        )),
    }
}

/// `go` in `dir`, with the toolchain installed here and no workspace above.
fn go(dir: &Path, args: &[&str]) -> Result<Output, String> {
    let mut command = Command::new("go");
    command
        .args(args)
        .current_dir(dir)
        .env("GOTOOLCHAIN", "local")
        .env("GOWORK", "off");
    for variable in GIT_VARIABLES {
        command.env_remove(variable);
    }
    command.output().map_err(|e| format!("go: {e}"))
}

/// What a run printed, both streams.
pub(crate) fn said(ran: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&ran.stdout),
        String::from_utf8_lossy(&ran.stderr)
    )
}

/// `git` in `repo`, as nobody's own: no hooks, no signing, a fixed author.
pub(crate) fn git(repo: &Path, args: &[&str]) -> Result<(), String> {
    let mut command = Command::new("git");
    command
        .args([
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "user.name=attack-bench",
            "-c",
            "user.email=attack-bench@example.invalid",
        ])
        .args(args)
        .current_dir(repo);
    for variable in GIT_VARIABLES {
        command.env_remove(variable);
    }
    let ran = command.output().map_err(|e| format!("git: {e}"))?;
    match ran.status.success() {
        true => Ok(()),
        false => Err(format!("git {}: {}", args.join(" "), said(&ran))),
    }
}

/// Every file under `from` copied under `to`; a link is refused, so a copy
/// never reaches out of the case.
pub(crate) fn copy_tree(from: &Path, to: &Path) -> Result<(), String> {
    let mut folders = vec![(from.to_path_buf(), to.to_path_buf())];
    while let Some((source, target)) = folders.pop() {
        std::fs::create_dir_all(&target).map_err(|e| format!("{}: {e}", target.display()))?;
        let entries =
            std::fs::read_dir(&source).map_err(|e| format!("{}: {e}", source.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("{}: {e}", source.display()))?;
            let kind = entry.file_type().map_err(|e| e.to_string())?;
            let (path, into) = (entry.path(), target.join(entry.file_name()));
            if kind.is_dir() {
                folders.push((path, into));
            } else if kind.is_file() {
                std::fs::copy(&path, &into).map_err(|e| format!("{}: {e}", path.display()))?;
            } else {
                return Err(format!("{} is not a file or a folder", path.display()));
            }
        }
    }
    Ok(())
}

/// `text` at `path`, its folder made.
pub(crate) fn write(path: &Path, text: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    std::fs::write(path, text).map_err(|e| format!("{}: {e}", path.display()))
}

/// A JSON file's text as a value, read up to [`MOST_BYTES`].
pub(crate) fn read_json(path: &Path) -> Result<Value, String> {
    let file = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let bytes = devflow_engine::fsguard::read_within(file, MOST_BYTES)
        .map_err(|e| format!("{}: {e}", path.display()))?
        .ok_or_else(|| format!("{}: larger than {MOST_BYTES} bytes", path.display()))?;
    serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", path.display()))
}

#[cfg(test)]
#[path = "bench_tests.rs"]
mod tests;
