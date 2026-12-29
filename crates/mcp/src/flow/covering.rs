//! What of a work item's change its attacks left unread
//! ([`devflow_engine::covers`]), read once for the gate, the attack and the
//! review's next step.

use std::path::Path;

use devflow_engine::config::{AttackRun, Config};
use devflow_engine::covers::{self, Covered};
use devflow_engine::gate::Left;
use devflow_engine::git;
use devflow_engine::models;
use serde_json::Value;

use crate::project::Project;

/// The item's change and how its attacks stand against it.
pub struct Standing {
    /// Where the item's change begins, and HEAD.
    pub base: String,
    pub head: String,
    pub left: Left,
}

impl Standing {
    /// The diff of what no attack read.
    pub fn diff(&self, root: &Path) -> Result<String, String> {
        diff(root, &self.base, &self.head, &self.left.covered)
    }
}

/// Where `item`'s change begins: where it started, else where HEAD left the
/// default branch, also when the commit it started at is gone. `None` when
/// HEAD no longer shares history with the start.
pub fn base_of(project: &Project, item: &str) -> Option<String> {
    let root = project.root.as_path();
    let started = project
        .start_of(item)
        .filter(|started| git::commit_of(root, started).is_ok());
    git::review_base(root, started.as_deref()).ok()
}

/// The item's rounds in a row that left a hole open at `block_on`, once
/// they reach what `stages.attack.rounds` allows since the person's last
/// decision, with what a decision now is kept as.
pub fn stopped(
    project: &Project,
    config: &Config,
    consent: &crate::consent::Consent,
    item: &str,
) -> Option<(usize, covers::Decided)> {
    // A release's attack is asked by name each time, and holds no item.
    if matches!(
        models::attack_run(config),
        AttackRun::Off | AttackRun::Release
    ) {
        return None;
    }
    let (runs, lineage) = (project.runs(), project.lineage().ok());
    let base = base_of(project, item).unwrap_or_default();
    let asked = covers::Item {
        root: project.root.as_path(),
        runs: &runs,
        lineage: lineage.as_ref(),
        card: item,
        base: &base,
        head: "HEAD",
    };
    let rounds = covers::rounds(&asked, consent.went_on(&project.root, item).as_ref());
    let most = usize::from(config.stages.attack.most_rounds());
    (rounds.count >= most).then_some((rounds.count, rounds.now?))
}

/// How `item` stands; `None` where git cannot say.
pub fn standing(
    project: &Project,
    config: &Config,
    item: &str,
    evidence: Option<&Value>,
) -> Option<Standing> {
    let root = project.root.as_path();
    let base = base_of(project, item)?;
    let head = git::head_of(root).ok()?;
    let (runs, lineage) = (project.runs(), project.lineage().ok());
    let proofs = evidence
        .map(devflow_engine::fresh::proofs)
        .unwrap_or_default();
    let asked = covers::Item {
        root,
        runs: &runs,
        lineage: lineage.as_ref(),
        card: item,
        base: &base,
        head: &head,
    };
    let mut covered = covers::read(&asked, &proofs).ok()?;
    let block_on = &config.review.block_on;
    covered.reopened.retain(|one| {
        one.severity
            .is_none_or(|severity| block_on.contains(&severity))
    });
    let due = due(root, config, &base, &head, &covered);
    Some(Standing {
        base,
        head,
        left: Left {
            covered,
            due,
            ..Left::default()
        },
    })
}

/// The diff of what `covered` left unread.
fn diff(root: &Path, base: &str, head: &str, covered: &Covered) -> Result<String, String> {
    let from = covered.last.as_ref().map_or(base, |last| &last.head);
    git::diff_of(root, (from, head), &covered.files, &covered.loose).map_err(|err| err.to_string())
}

fn due(root: &Path, config: &Config, base: &str, head: &str, covered: &Covered) -> bool {
    if covered.files.is_empty() {
        return false;
    }
    let mut covered = covered.clone();
    if let (AttackRun::Sensitive, Some(last)) = (models::attack_run(config), covered.last.as_ref())
    {
        // What a merge of the default branch brought as it is there is not
        // the item's: it does not make an attack due. A file the item had
        // changed, or the merge resolved, still counts.
        let brought = git::merged_from_default(root, &last.head, head);
        let kept = brought.and_then(|from| {
            let now = git::code_since(root, &from, Some(head)).ok()?;
            let met = git::merge_base(root, &from, &last.head).ok()?;
            let had = git::code_since(root, &met, Some(&last.head)).ok()?;
            Some([now, had, covered.loose.clone()].concat())
        });
        if let Some(kept) = kept {
            covered.files.retain(|file| kept.contains(file));
        }
    }
    // A diff git cannot write is not one nobody has to attack.
    diff(root, base, head, &covered).map_or(true, |diff| {
        models::attack_left(config, &covered.files, &diff)
    })
}
