//! What of a work item's change was looked at, as the gate holds it
//! ([`devflow_engine::coverage`]): the change's cells seeded anew, each as
//! the item's newest review and attack left it, and those the person
//! waived; and `devflow coverage waive`, on a terminal only.

use std::path::Path;
use std::process::ExitCode;

use devflow_engine::config::{Config, Coverage as Counted};
use devflow_engine::coverage::{self, Cell, Coverage, State};
use devflow_engine::review::Git;
use devflow_engine::work::{WorkItem, WorkItems};
use devflow_engine::{git, State as Read};

use crate::consent::{Consent, How, Waiver};
use crate::project::Project;

/// The most of a file read for a waiver's digest.
const MOST_BYTES: u64 = 4 * 1024 * 1024;

/// How the item's coverage counts at its gate, and its cells; `None` when
/// it is off, when no review read the item yet, or where git cannot say.
pub fn of_item(
    project: &Project,
    consent: &Consent,
    config: &Config,
    item: &WorkItem,
) -> Option<(Counted, Coverage)> {
    let root = project.root.as_path();
    if config.review.covers().max(config.stages.attack.covers()) == Counted::Off {
        return None;
    }
    let runs = project.runs();
    let of_run = |file: &str| {
        let (_, at) = runs.newest_with(&item.id, file)?;
        Some(coverage::read(at.parent()?))
    };
    let review = of_run(devflow_engine::review::FINDINGS)?;
    let base = crate::guard::base_of(project, &item.id)?;
    let base = git::review_base(root, Some(&base)).ok()?;
    let head = git::head_of(root).ok()?;
    let read = git::review_diff(root, &base, &head).ok()?;
    let change = Git {
        base: &base,
        head: &head,
        files: &read.files,
        diff: &read.diff,
    };
    let seeded = coverage::of_change(root, config, &item.body, change).ok()?;
    // The attack's word counts where its stage is due.
    let mut mode = config.review.covers();
    if seeded.attacked {
        mode = mode.max(config.stages.attack.covers());
    }
    if mode == Counted::Off {
        return None;
    }
    let attack = of_run(devflow_engine::attack::REPORT).flatten();
    let kept: Vec<Coverage> = review.into_iter().chain(attack).collect();
    let mut cells = coverage::standing(seeded, &kept);
    let waived = consent.waived(root, &item.id);
    for cell in &mut cells.cells {
        let stands = waived.get(&cell.id).filter(|waiver| {
            matches!(cell.state, State::Open | State::Stalled)
                && digest(root, &head, cell).is_some_and(|now| now == waiver.digest)
        });
        if let Some(waiver) = stands {
            cell.state = State::Waived;
            cell.reason = Some(waiver.reason.clone());
            cell.by = Some("person".to_owned());
        }
    }
    Some((mode, cells))
}

/// What names a cell's files as they are at `head`: any change to one
/// changes it.
fn digest(root: &Path, head: &str, cell: &Cell) -> Option<String> {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    for file in &cell.files {
        let text = git::text_at(root, head, file, MOST_BYTES).ok()?;
        hasher.update(serde_json::json!([file, text]).to_string().as_bytes());
    }
    Some(format!("sha256:{:x}", hasher.finalize()))
}

/// `devflow coverage waive <item> <cell>... --reason <text>`: the cells
/// shown, and kept as waived after the person's yes on a terminal.
pub fn waive(
    root: &Path,
    item: &str,
    named: &[String],
    reason: &str,
    consent: &Consent,
) -> ExitCode {
    match waiving(root, item, named, reason, consent) {
        Ok(said) => {
            println!("{said}");
            ExitCode::SUCCESS
        }
        Err(why) => {
            eprintln!("devflow: {why}");
            ExitCode::FAILURE
        }
    }
}

fn waiving(
    root: &Path,
    item: &str,
    named: &[String],
    reason: &str,
    consent: &Consent,
) -> Result<String, String> {
    if !devflow_engine::work::plain_id(item) {
        return Err("a work item is named by its id".to_owned());
    }
    let reason = reason.trim();
    if reason.chars().count() < coverage::SHORTEST_REASON {
        return Err(format!(
            "say why in `--reason`, in {} characters or more",
            coverage::SHORTEST_REASON
        ));
    }
    let project = Project::at(root);
    let Read::Valid(_, config) = project.read() else {
        return Err("devflow.yaml does not read: `devflow status` says why".to_owned());
    };
    let Ok(Some(found)) = project.items().get(item) else {
        return Err(format!("there is no work item `{item}` here"));
    };
    let (config, _) = crate::guard::in_force(&project, consent, &config, item);
    let (_, cells) = of_item(&project, consent, &config, &found)
        .ok_or("this item has no coverage: it is off, or no review read the item yet")?;
    let head = git::head_of(&project.root).map_err(|err| err.to_string())?;
    let mut waivers = Vec::new();
    println!("Waived, these spots of `{item}` were looked at by nobody:\n");
    for id in named {
        let cell = cells
            .cells
            .iter()
            .find(|cell| &cell.id == id)
            .ok_or_else(|| format!("`{id}` is no cell of `{item}`: the gate lists them"))?;
        if !matches!(cell.state, State::Open | State::Stalled) {
            println!("  - {id} {}: closed already", coverage::said(cell));
            continue;
        }
        println!("  - {id} {}", coverage::said(cell));
        let digest = digest(&project.root, &head, cell)
            .ok_or_else(|| format!("{id}: its files cannot be read at HEAD"))?;
        waivers.push((
            id.clone(),
            Waiver {
                digest,
                reason: reason.to_owned(),
            },
        ));
    }
    if waivers.is_empty() {
        return Ok("\nNothing to waive.".to_owned());
    }
    println!("\nReason: {reason}\nA waiver lapses when a file of its spot changes.");
    if !crate::cli::confirmed("Let the item be done without them?")? {
        return Ok(format!(
            "Not waived: the gate keeps counting them on `{item}`."
        ));
    }
    let ids: Vec<&str> = waivers.iter().map(|(id, _)| id.as_str()).collect();
    let what = format!(
        "{item} may be done without {} ({reason}), by {}",
        ids.join(", "),
        crate::guard::who(&project.root)
    );
    consent.waive(&project.root, item, &waivers)?;
    consent.record(
        &project.root,
        &what,
        How::Terminal,
        "coverage waive",
        std::time::SystemTime::now(),
    )?;
    Ok("Waived until a file of its spot changes.".to_owned())
}
