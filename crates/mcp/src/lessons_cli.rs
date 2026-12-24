//! `devflow lessons`: what earlier runs taught this project, and the
//! person's yes that takes one into a persona's overlay.

use std::path::Path;
use std::process::ExitCode;

use devflow_engine::lessons::{self, Lesson};

use crate::{cli, project, Learning};

/// The comparisons `review-bench --compare` kept on this machine.
const BENCH: &str = "bench-comparisons.txt";
/// The most of them shown, from the last.
const MOST_SHOWN: usize = 40;

pub fn command(root: &Path, action: Learning) -> ExitCode {
    let said = match action {
        Learning::List => listed(root),
        Learning::Adopt { id } => adopting(root, &id),
    };
    match said {
        Ok(said) => {
            println!("{said}");
            ExitCode::SUCCESS
        }
        Err(why) => {
            eprintln!("devflow lessons: {why}");
            ExitCode::FAILURE
        }
    }
}

fn home(project: &project::Project) -> Result<std::path::PathBuf, String> {
    devflow_engine::lineage::home(&project.cache(), &project.root)
}

fn line(one: &Lesson) -> String {
    let state = match (one.retired, one.adopted) {
        (true, _) => " (retired)",
        (_, true) => " (adopted)",
        _ => "",
    };
    format!("{}{state}  {}  {}", one.id, one.cue.files, one.action)
}

fn listed(root: &Path) -> Result<String, String> {
    let lessons = lessons::read(&home(&project::Project::at(root))?);
    if lessons.is_empty() {
        return Ok("No lesson yet: an attack that confirms a hole, or a finding you call false, teaches one.".to_owned());
    }
    Ok(lessons.iter().map(line).collect::<Vec<_>>().join("\n"))
}

/// What the bench last measured here, or that it measured nothing.
fn measured() -> String {
    let kept = devflow_engine::home::cache_dir()
        .and_then(|cache| std::fs::read_to_string(cache.join(BENCH)).ok())
        .unwrap_or_default();
    let lines: Vec<&str> = kept.lines().collect();
    match lines.is_empty() {
        true => "No bench comparison was kept on this machine: nothing says yet that lessons help."
            .to_owned(),
        false => lines[lines.len().saturating_sub(MOST_SHOWN)..].join("\n"),
    }
}

fn adopting(root: &Path, id: &str) -> Result<String, String> {
    let project = project::Project::at(root);
    let home = home(&project)?;
    let lessons = lessons::read(&home);
    let one = lessons
        .iter()
        .find(|one| one.id == id)
        .ok_or_else(|| format!("there is no lesson `{id}`: `devflow lessons list` shows them"))?;
    let (at, _) = lessons::adopted(&project.root, one)?;
    println!("{}\n\nIt stands on:", line(one));
    for row in &one.evidence {
        println!("  - {row}");
    }
    println!("\nThe last bench comparisons:\n{}\n", measured());
    if !cli::confirmed(&format!("Add it to {at}?"))? {
        return Ok("Not adopted.".to_owned());
    }
    let at = lessons::adopt(&project.root, &home, id)?;
    Ok(format!(
        "Added to {at}: commit it for the readers to follow it."
    ))
}
