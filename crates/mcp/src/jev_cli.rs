//! `devflow jev`: Decisions through OpenRouter, set up by the person. Off
//! until a key is kept; the key is read from `OPENROUTER_API_KEY` or kept in
//! `$XDG_CONFIG_HOME/devflow/credentials` (mode 0600), never in a
//! repository, and never printed.

use std::io::{BufRead, IsTerminal, Read, Write};
use std::path::Path;
use std::process::ExitCode;

use serde_json::json;

use crate::credentials;
use crate::decisions::deciding::{self, Asking, Decided};
use crate::decisions::log::Log;
use crate::decisions::rubric::{Rubric, Threshold};
use crate::decisions::settings::Settings;

#[derive(clap::Args, Default)]
pub struct Setup {
    /// The model to ask. typesafe/jev-1.13 when left out.
    #[arg(long)]
    model: Option<String>,
    /// The provider's address: https, or a service on this machine.
    #[arg(long)]
    url: Option<String>,
    /// What Decisions may spend in a day, in dollars.
    #[arg(long, value_name = "USD")]
    daily_cap: Option<f64>,
    /// Read the key from stdin, for a key manager's pipe; else it is asked on
    /// the terminal without echo, or `OPENROUTER_API_KEY` is used as it is.
    #[arg(long)]
    key_stdin: bool,
}

fn failed(why: &str) -> ExitCode {
    eprintln!("devflow: {why}");
    ExitCode::FAILURE
}

/// The key, asked without echo on a terminal.
fn asked_key() -> Result<String, String> {
    let quiet = echo(false);
    let shown = if quiet { "hidden" } else { "shown" };
    print!("OpenRouter key (input {shown}; Enter keeps the one set): ");
    let _ = std::io::stdout().flush();
    let mut said = String::new();
    let read = std::io::stdin().lock().read_line(&mut said);
    if quiet {
        echo(true);
    }
    println!();
    read.map_err(|err| err.to_string())?;
    Ok(said.trim().to_owned())
}

/// Turns the terminal's echo off or on; whether it could.
fn echo(on: bool) -> bool {
    let stty = || {
        devflow_engine::env::command("stty")
            .arg(if on { "echo" } else { "-echo" })
            .stdin(std::process::Stdio::inherit())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    };
    #[cfg(unix)]
    {
        stty()
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Console::{
            GetConsoleMode, GetStdHandle, SetConsoleMode, ENABLE_ECHO_INPUT, STD_INPUT_HANDLE,
        };
        // SAFETY: this process's own console input; the mode's place is a
        // local. Git Bash's own terminal is no console: its `stty` does it.
        unsafe {
            let input = GetStdHandle(STD_INPUT_HANDLE);
            let mut mode = 0;
            if GetConsoleMode(input, &mut mode) == 0 {
                return stty();
            }
            let mode = if on {
                mode | ENABLE_ECHO_INPUT
            } else {
                mode & !ENABLE_ECHO_INPUT
            };
            SetConsoleMode(input, mode) != 0
        }
    }
}

/// A key as a provider issues one: one word, not too long.
pub fn plain_key(key: &str) -> bool {
    !key.is_empty() && key.len() <= 512 && !key.chars().any(char::is_whitespace)
}

pub fn setup(how: &Setup) -> ExitCode {
    match set_up(how) {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => failed(&why),
    }
}

/// [`setup`], answering why it could not.
pub fn set_up(how: &Setup) -> Result<(), String> {
    let Some(file) = Settings::file() else {
        return Err("no home folder to keep the settings in".to_owned());
    };
    let mut settings = Settings::read_at(&file);
    if let Some(model) = &how.model {
        settings.model = model.trim().to_owned();
    }
    if let Some(url) = &how.url {
        settings.url = url.trim().trim_end_matches('/').to_owned();
    }
    if let Some(cap) = how.daily_cap {
        settings.daily_cap_usd = cap;
    }
    settings.checked()?;
    let key = if how.key_stdin {
        let mut said = String::new();
        if std::io::stdin()
            .take(4096)
            .read_to_string(&mut said)
            .is_err()
        {
            return Err("the key could not be read from stdin".to_owned());
        }
        Some(said.trim().to_owned())
    } else if std::io::stdin().is_terminal() && credentials::source() != Some(credentials::ENV) {
        Some(asked_key()?).filter(|key| !key.is_empty())
    } else {
        None
    };
    if let Some(key) = &key {
        if !plain_key(key) {
            return Err("that is not a key".to_owned());
        }
        let kept = credentials::file().ok_or("no home folder to keep the key in")?;
        credentials::write_key(&kept, key)?;
    }
    settings.write_at(&file)?;
    println!(
        "Decisions: {} at {}, model {}, up to ${:.2} a day.",
        settings.provider,
        settings.base(),
        settings.model(),
        settings.daily_cap_usd
    );
    match credentials::source() {
        Some(credentials::ENV) => println!("Key: from {}.", credentials::ENV),
        Some(_) => println!(
            "Key: kept in {} (readable by you only).",
            credentials::file()
                .map(|file| file.display().to_string())
                .unwrap_or_default()
        ),
        None => println!(
            "Key: none yet, so Decisions stays off. Set {} or run this again on a terminal.",
            credentials::ENV
        ),
    }
    println!(
        "A project asks Decisions once its devflow.yaml says `decisions: {{ use: true }}`; \
         `devflow jev test` checks the key."
    );
    Ok(())
}

pub fn status() -> ExitCode {
    let settings = Settings::of_user();
    let log = Log::of_user();
    let spent = log.spend_since(deciding::today(deciding::now()));
    println!(
        "Provider: {} at {}\nModel: {}\nDaily cap: ${:.2} (spent today: ${spent:.4})",
        settings.provider,
        settings.base(),
        settings.model(),
        settings.daily_cap_usd
    );
    match credentials::source() {
        Some(source) => println!("Key: set ({source})"),
        None => println!("Key: none: Decisions is off (`devflow jev setup`)"),
    }
    if !settings.opted_out.is_empty() {
        println!("Never sent: {}", settings.opted_out.join(", "));
    }
    ExitCode::SUCCESS
}

/// One question with an obvious answer, through the path every decision
/// takes: whether the key and the provider answer, and what it cost.
pub fn test() -> ExitCode {
    let settings = Settings::of_user();
    let conf = settings.conf(credentials::openrouter_key());
    let rubric = Rubric {
        name: "devflow.test".to_owned(),
        version: Some("1".to_owned()),
        questions: json!({ "blue": { "type": "noul", "instructions": "Does the state say the sky is blue?" } }),
        thresholds: [(
            "blue".to_owned(),
            Threshold {
                min: Some(0.5),
                ..Threshold::default()
            },
        )]
        .into(),
    };
    let state = json!("The sky is blue.");
    let asking = Asking {
        project_id: None,
        card_id: None,
        gate: "devflow.test",
        mode: "shadow",
        rubric: Some(&rubric),
        state: &state,
        questions: &rubric.questions,
    };
    let (decided, _) = deciding::decide_logged(&Log::of_user(), &conf, &asking, deciding::now());
    match decided {
        Decided::Answered {
            answers,
            cost_usd,
            latency_ms,
            ..
        } => {
            let p = crate::decisions::rubric::scalar(&answers["blue"]).unwrap_or_default();
            println!("Decisions answered: p={p:.2} in {latency_ms} ms for ${cost_usd:.5}.");
            ExitCode::SUCCESS
        }
        Decided::Skipped(skip) => failed(&skip.reason()),
    }
}

/// Takes the kept key away, which turns Decisions off where no
/// `OPENROUTER_API_KEY` is set.
pub fn forget() -> ExitCode {
    let Some(file) = credentials::file() else {
        return failed("no home folder");
    };
    match credentials::forget_key(&file) {
        Ok(true) => println!("The kept key is gone."),
        Ok(false) => println!("No key was kept."),
        Err(why) => return failed(&why),
    }
    if credentials::source() == Some(credentials::ENV) {
        println!("{} is still set in this shell.", credentials::ENV);
    }
    ExitCode::SUCCESS
}

/// Keeps a project's state from ever being sent, or lets it be again.
pub fn send(root: &Path, yes: bool) -> ExitCode {
    let Some(file) = Settings::file() else {
        return failed("no home folder");
    };
    let mut settings = Settings::read_at(&file);
    let project = crate::flow::jev::project_id(&crate::project::Project::at(root));
    settings.opted_out.retain(|one| *one != project);
    if !yes {
        settings.opted_out.push(project.clone());
    }
    match settings.write_at(&file) {
        Ok(()) => {
            println!(
                "{project}: its state is {} to Decisions.",
                if yes { "sent" } else { "never sent" }
            );
            ExitCode::SUCCESS
        }
        Err(why) => failed(&why),
    }
}

#[cfg(test)]
#[path = "jev_cli_tests.rs"]
mod tests;
