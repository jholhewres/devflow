//! `devflow setup --attack --server <name>`: the docker on another machine
//! where this project's exploits run, chosen by the person. What it is and
//! what goes there is shown before the yes; the choice is kept on this
//! machine, and no file of a repository names one.

use std::ffi::OsStr;
use std::path::Path;
use std::time::SystemTime;

use devflow_engine::folder::State;
use devflow_engine::server::{Reached, Server};

use crate::consent::Consent;
use crate::project::Project;
use crate::setup_cli::Confirm;
use crate::yes::Yes;

/// What brings the exploits back to this machine.
const LOCAL: &str = "local";

/// The image the project's exploits run in: devflow.yaml's, or the one of
/// the runner it tests with.
fn image_of(project: &Project) -> Result<String, String> {
    let root = project.root.as_path();
    if let State::Valid(_, config) = project.read() {
        if let Some(image) = &config.stages.attack.image {
            return Ok(image.clone());
        }
    }
    let detected = devflow_engine::detect::detected(root, crate::flow::setup::machine(root));
    devflow_engine::detect::exploit_test_at(root, &detected)
        .map(|found| found.image)
        .ok_or_else(|| {
            "no image is known for this project's tests: set stages.attack.image first".to_owned()
        })
}

pub fn choose(
    root: &Path,
    name: &str,
    consent: &Consent,
    path: &OsStr,
    yes: Yes,
    confirm: Confirm,
) -> Result<(), String> {
    devflow_engine::sandbox::attacks_here()?;
    let project = Project::at(root);
    let root = project.root.as_path();
    let now = SystemTime::now();
    if name == LOCAL {
        if consent.server(root).is_none() {
            println!("The attack's exploits run on this machine already.");
            return Ok(());
        }
        if confirm("Run this project's exploits on this machine again?")? {
            consent.choose_server(root, None, yes.how(), now)?;
            println!("They run on this machine.");
        }
        return Ok(());
    }
    let image = image_of(&project)?;
    let docker = devflow_engine::env::found_on(path, OsStr::new("docker"));
    let server = Server::named(name, docker.as_deref())?;
    println!("Asking {name} what its docker is.");
    let said = |why: String| format!("{name} cannot run them: {why}");
    let reached = Reached::to(&server, path).map_err(said)?;
    reached.holds().map_err(said)?;
    let there = reached.has(&image).map_err(said)?;
    for line in shown(&project, &reached, &image, there) {
        println!("{line}");
    }
    if !confirm(&format!("Run this project's exploits on {name}?"))? {
        println!("Nothing changed.");
        return Ok(());
    }
    consent.choose_server(root, Some(&server), yes.how(), now)?;
    if !there {
        if confirm(&format!("Pull {image} there? It stays there."))? {
            println!("Pulling {image}.");
            reached.pull(&image).map_err(said)?;
        } else {
            println!("No exploit runs there until it has {image}.");
        }
    }
    println!(
        "Chosen. `{}` proves it with a canary.",
        crate::doctor::PROVE
    );
    Ok(())
}

/// What the person's yes is to: the docker there, what goes to it and what
/// stays.
fn shown(project: &Project, reached: &Reached, image: &str, there: bool) -> Vec<String> {
    let facts = &reached.facts;
    let mut said = vec![
        format!(
            "The exploits of {} will run on {}, and no longer on this machine:",
            project.root.display(),
            reached.server.name
        ),
        format!(
            "  - its docker is {} on linux/{}{}",
            facts.version,
            facts.arch,
            if facts.rootless { ", rootless" } else { "" }
        ),
    ];
    if !facts.rootless {
        said.push(
            "  - CAREFUL: that docker is not rootless, so code that got out of its container \
             would be root on that machine"
                .to_owned(),
        );
    }
    said.extend([
        "  - goes there: the code as committed, each exploit and the installed dependencies, \
         into a container with no network that is removed when it ends"
            .to_owned(),
        "  - stays here: .git, .env files, keys and tools' credentials, told by their names: a \
         secret written in the code goes with it"
            .to_owned(),
        match there {
            true => format!("  - its image {image} is there"),
            false => {
                format!("  - its image {image} is not there: it is pulled on your yes, and stays")
            }
        },
        "  - if it does not answer, no exploit runs: never here instead".to_owned(),
    ]);
    said
}

#[cfg(test)]
#[path = "server_cli_tests.rs"]
mod tests;
