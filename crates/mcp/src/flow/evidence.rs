//! `evidence`: a work item's checks run in the project, the run kept in
//! `<dir>/runs/<item>/<time>/`, and a comment on the item naming its files.

use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use devflow_engine::attack;
use devflow_engine::config::Config;
use devflow_engine::evidence::{self, Card, Given};
use devflow_engine::runs::Attached;
use serde_json::{json, Value};

use super::{as_engine, context_of, item_here, links, redact, signed};
use crate::project::Project;
use crate::server::Server;

/// How long all of one call's checks may take: past the longest a client
/// waits on a tool, the answer would come to nobody.
pub const BUDGET: Duration = Duration::from_secs(50 * 60);

pub fn evidence(server: &Server, params: Value) -> Result<Value, String> {
    let project = server.project();
    let state = project.read();
    let config = super::config_for(&project, &state, &server.consent, "execution")?;
    let asked = evidence::asked(&as_engine(&params))?;
    let item = item_here(&project, &asked.card)?;
    let targets = super::targets_in_force(&project, config, &server.consent);
    let context = context_of(&project, &item, &targets);
    let runs = project.runs();
    let found = evidence::gathered(&Given {
        dialect: &devflow_engine::Dialect::DEVFLOW,
        root: &project.root,
        runs: &runs,
        locks: &project.locks(),
        config,
        asked: &asked,
        card: Card {
            id: &item.id,
            title: &item.title,
            body: &item.body,
        },
        context: &context,
        budget: BUDGET,
        redact: &redact,
        at: SystemTime::now(),
    })?;
    let run = PathBuf::from(&found.folder);
    let files = found.files(&run);
    let attached = Attached {
        names: files.clone(),
        left_out: Vec::new(),
    };
    signed(
        &project,
        &item.id,
        &evidence::comment(&found, &links(&project, &run, &files)),
    );
    let under = run
        .strip_prefix(&project.root)
        .map(|relative| relative.display().to_string())
        .unwrap_or_else(|_| found.folder.clone());
    let mut answer = evidence::summary(&found, &attached, &under);
    if asked.checks.is_none() {
        if let Some(why) = early(server, &project, config, &item.id) {
            answer["early"] = json!(why);
        }
    }
    Ok(answer)
}

/// Why the whole suite ran too soon to close the item, between two rounds
/// of its attack: said, never refused.
fn early(server: &Server, project: &Project, config: &Config, item: &str) -> Option<String> {
    let (config, _) = crate::guard::in_force(project, &server.consent, config, item);
    if !devflow_engine::models::attack_reads_the_diff(&config) {
        return None;
    }
    let lineage = project.lineage().ok();
    let (run, report) = devflow_engine::covers::newest(&project.runs(), lineage.as_ref(), item)?;
    let why = if !attack::to_prove(&report, &config.review.block_on).is_empty() {
        format!("run {run} of the attack has holes to prove shut")
    } else if super::covering::standing(project, &config, item, None)?
        .left
        .due
    {
        format!("the code changed since run {run} attacked it")
    } else {
        return None;
    };
    Some(format!(
        "{why}, so more changes may come. Between rounds run only the tests of what changed; the gate wants the whole suite once, after the last change."
    ))
}
