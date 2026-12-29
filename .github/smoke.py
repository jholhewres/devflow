"""An installed devflow, used as a person's tools use it: its version, the
doctor, the MCP server, the Stop hook, and one work item from its brief to
done. Everything happens in folders of its own, with a home of its own.

    python .github/smoke.py <devflow binary> <version>
"""

import json
import os
import pathlib
import subprocess
import sys
import tempfile

BIN = str(pathlib.Path(sys.argv[1]).resolve())
VERSION = sys.argv[2]
WINDOWS = os.name == "nt"
CHECK = """#!/bin/sh
mkdir -p "$DEVFLOW_REPORT_DIR"
cat > "$DEVFLOW_REPORT_DIR/report.xml" <<'XML'
<testsuite name="unit" tests="1" failures="0"><testcase classname="rename" name="renames"/></testsuite>
XML
"""


def main():
    said = subprocess.run([BIN, "--version"], capture_output=True, text=True, check=True).stdout
    assert said.strip() == f"devflow {VERSION}", said
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as made:
        base = pathlib.Path(made).resolve() / "a folder with spaces"
        home, root = base / "home", base / "shop"
        home.mkdir(parents=True)
        root.mkdir()
        env = {
            **os.environ,
            "HOME": str(home),
            "USERPROFILE": str(home),
            "XDG_CONFIG_HOME": str(home / "config"),
            "XDG_CACHE_HOME": str(home / "cache"),
            "XDG_STATE_HOME": str(home / "state"),
            "DEVFLOW_NO_UPDATE": "1",
        }
        if WINDOWS:
            shells(env, root)
        project(env, root)
        item(env, home, root)
    print("smoke: every step passed")


def shells(env, root):
    """The same binary from cmd, PowerShell and Git Bash."""
    for shell in (
        f'cmd /d /s /c ""{BIN}" --version"',
        ["powershell", "-NoProfile", "-Command", f"& '{BIN}' --version"],
        [git_sh(), "-c", '"$0" --version', BIN],
    ):
        said = subprocess.run(shell, cwd=root, env=env, capture_output=True, text=True)
        assert said.stdout.strip() == f"devflow {VERSION}", (shell, said)
        print("ran from", shell if isinstance(shell, str) else shell[0])


def git_sh():
    root = pathlib.Path(run(["git", "--exec-path"])).parents[2]
    return str(root / "bin" / "sh.exe")


def run(argv, **more):
    done = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", **more)
    assert done.returncode == 0, (argv, done.returncode, done.stdout, done.stderr)
    return done.stdout.strip()


def git(root, *argv):
    return run(["git", *argv], cwd=root)


def project(env, root):
    git(root, "init", "-q", "--initial-branch=main")
    git(root, "config", "user.email", "test@example.invalid")
    git(root, "config", "user.name", "Test")
    git(root, "config", "commit.gpgsign", "false")
    # As Git for Windows is set up unless the person says otherwise.
    git(root, "config", "core.autocrlf", "true" if WINDOWS else "false")
    (root / "check.sh").write_bytes(CHECK.encode())
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "first")
    doctor = subprocess.run(
        [BIN, "doctor"], cwd=root, env=env, capture_output=True, text=True, encoding="utf-8"
    )
    print(doctor.stdout, doctor.stderr)
    assert "git" in doctor.stdout, doctor


class Mcp:
    def __init__(self, env, root):
        self.server = subprocess.Popen(
            [BIN, "mcp"],
            cwd=root,
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            encoding="utf-8",
        )
        self.at = 0
        self.ask("initialize", {"protocolVersion": "2025-06-18"})

    def ask(self, method, params):
        self.at += 1
        asked = {"jsonrpc": "2.0", "id": self.at, "method": method, "params": params}
        self.server.stdin.write(json.dumps(asked) + "\n")
        self.server.stdin.flush()
        return json.loads(self.server.stdout.readline())["result"]

    def tool(self, name, **arguments):
        return self.ask("tools/call", {"name": name, "arguments": arguments})

    def call(self, name, **arguments):
        said = self.tool(name, **arguments)
        assert not said["isError"], (name, said["content"])
        print("mcp:", name)
        return said["structuredContent"]


def switched_on(home, root):
    """The person's switch, in this run's own home."""
    file = root / ".devflow" / "devflow.yaml"
    text = file.read_text(encoding="utf-8").replace("enabled: false", "enabled: true")
    file.write_bytes(text.encode())
    folder = home / "config" / "devflow"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "consent.json").write_text(json.dumps({"enabled": [str(root)]}))


def item(env, home, root):
    mcp = Mcp(env, root)
    checks = [{"name": "unit", "run": "sh check.sh", "report": "junit"}]
    wanted = {"preset": "custom", "set": {"stages.execution.checks": checks}}
    mcp.call("setup", **wanted)
    mcp.call("setup", **wanted, apply=True)
    switched_on(home, root)
    assert mcp.call("status")["state"] == "active"
    epic = mcp.call(
        "brief", title="Rename", goal="Rename", success="it changes", out_of_scope=["prices"]
    )["item"]
    plan = [
        {
            "key": "s1",
            "title": "Rename changes the title",
            "build": "A rename changes the title.",
            "criteria": ["rename changes the title"],
            "verify": "sh check.sh",
        }
    ]
    mcp.call("plan", epic=epic, items=plan)
    one = mcp.call("plan", epic=epic, apply=True)["starts_now"][0]
    mcp.call("start", item=one)
    (root / "src.txt").write_bytes(b"renamed\n")
    git(root, "add", "src.txt")
    git(root, "commit", "-q", "-m", "rename")
    # The Stop hook holds a turn that would end with the item open.
    payload = json.dumps({"cwd": str(root), "hook_event_name": "Stop"})
    held = run([BIN, "hook", "stop", "--agent", "claude"], cwd=root, env=env, input=payload)
    assert json.loads(held)["decision"] == "block", held
    print("hook: the turn was held")
    criteria = [{"criterion": "rename changes the title", "tests": ["rename.renames"]}]
    mcp.call("evidence", item=one, criteria=criteria)
    review = mcp.call("review", item=one)
    reports = [
        {
            "version": 1,
            "card": one,
            "base": review["base"],
            "head": git(root, "rev-parse", "HEAD"),
            "reviewers": [{"agent": "session", "persona": persona}],
            "verdict": "approve",
            "findings": [],
            "done_well": ["a small change"],
            "verification": {"tests": "read", "evidence": "green"},
        }
        for persona in review["pending"]
    ]
    mcp.call("review", item=one, run=review["run"], reports=reports)
    if WINDOWS:
        refused = mcp.tool("attack", item=one)
        assert refused["isError"], refused
        assert "does not run on Windows" in refused["content"][0]["text"], refused
        print("mcp: attack refused, nothing run")
    gate = mcp.call("gate", item=one)
    assert gate["result"] == "passed", gate
    assert mcp.call("finish", item=one, note="Renamed.")["state"] == "done"
    mcp.server.stdin.close()
    mcp.server.wait(timeout=30)


main()
