//! A project whose attacker is a script that counts its turns, for the
//! tests of what an attack reads again and what it only proves.

use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use super::item::{git, refuted, started, write, Started, ITEM};
use super::Mcp;

pub const SESSION: &str = "src/auth/session.txt";
pub const TOKEN: &str = "src/auth/token.txt";

pub struct Attacked {
    pub at: Started,
    pub bin: PathBuf,
}

/// devflow.yaml with the attack due as `run` says, run by the sandbox the
/// tests find here, and `more` in its stage.
fn yaml(run: &str, more: &str) -> String {
    let image = std::env::var(devflow_engine::sandbox::TEST_IMAGE).unwrap_or_default();
    let image = if image.is_empty() {
        String::new()
    } else {
        format!("    image: '{image}'\n")
    };
    format!(
        "version: 2\nenabled: true\nstages:\n  - uses: builtin/plan\n  - uses: builtin/execution\n    checks:\n      - {{ name: unit, run: sh check.sh, report: junit }}\n  - uses: builtin/review\n    enabled: false\n  - uses: builtin/attack\n    run: {run}\n    test: 'sh \"$DEVFLOW_EXPLOIT\"'\n    feedback: off\n    control: off\n{image}{more}  - uses: builtin/completion\n"
    )
}

/// The script that answers as claude: `<turn>-<n>.json` for the nth turn of
/// its kind, `attack` or `bypass`, else that what it tried is refuted.
fn attacker(bin: &Path) {
    std::fs::create_dir_all(bin).unwrap();
    std::fs::write(bin.join("nothing.json"), said(&json!([refuted()]))).unwrap();
    super::written_apart(
        &bin.join("claude"),
        &format!(
            "#!/bin/sh\ncd '{}' || exit 1\ncat > prompt.txt\nkind=attack\ngrep -q '^## Get past the fix' prompt.txt && kind=bypass\nn=1\nwhile [ -f \"$kind-$n.txt\" ]; do n=$((n + 1)); done\nmv prompt.txt \"$kind-$n.txt\"\nif [ -f \"$kind-$n.json\" ]; then cat \"$kind-$n.json\"; else cat nothing.json; fi\n",
            bin.display()
        ),
    );
}

fn said(hypotheses: &Value) -> String {
    json!({ "type": "result", "result": json!({ "version": 1, "hypotheses": hypotheses }).to_string() })
        .to_string()
}

/// A hole in `file`, shut once `file` says `word`.
pub fn hole(id: &str, file: &str, word: &str, severity: &str) -> Value {
    let said = format!("devflow-hole {word} is missing");
    json!({ "id": id, "title": format!("{file} goes without {word}"), "class": "authn",
        "file": file, "line": 1, "severity": severity, "status": "tried", "reason": "never checked",
        "exploit": { "path": format!("tests/{id}.sh"), "test": format!("{word}-test"),
            "code": format!("grep -q '{word}' {file} && exit 0; echo 'FAIL {word}-test'; echo '{said}'; exit 1\n"),
            "fails_with": said } })
}

pub fn attacked(run: &str, more: &str) -> Attacked {
    let mut at = started(&[(".devflow/devflow.yaml", &yaml(run, more))]);
    let bin = at.home.path().join("bin");
    attacker(&bin);
    at.mcp = Mcp::start_with(&at.root, at.home.path(), Some(&bin));
    at.mcp
        .ask("initialize", json!({ "protocolVersion": "2025-06-18" }));
    Attacked { at, bin }
}

impl Attacked {
    /// What the `turn`th turn of `kind` answers.
    pub fn answers(&self, kind: &str, turn: usize, hypotheses: Value) {
        std::fs::write(
            self.bin.join(format!("{kind}-{turn}.json")),
            said(&hypotheses),
        )
        .unwrap();
    }

    /// How many turns of `kind` the attacker was asked.
    pub fn turns(&self, kind: &str) -> usize {
        (1..)
            .take_while(|turn| self.bin.join(format!("{kind}-{turn}.txt")).exists())
            .count()
    }

    pub fn prompt(&self, kind: &str, turn: usize) -> String {
        std::fs::read_to_string(self.bin.join(format!("{kind}-{turn}.txt"))).unwrap()
    }

    pub fn commit(&self, files: &[(&str, &str)]) {
        for (file, text) in files {
            write(&self.at.root, file, text);
        }
        git(&self.at.root, &["add", "-A"]);
        git(&self.at.root, &["commit", "-q", "-m", "change"]);
    }

    pub fn attack(&mut self) -> Value {
        self.at.mcp.call("attack", json!({ "item": ITEM }))
    }

    /// The gate's answer, the whole suite run first.
    pub fn gate(&mut self) -> Value {
        self.at.evidence();
        self.at.mcp.call("gate", json!({ "item": ITEM }))
    }
}
