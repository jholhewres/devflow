# Install and updates

```sh
curl -fsSL https://raw.githubusercontent.com/jholhewres/devflow/main/install.sh | sh
devflow setup
```

`install.sh` checks the release's signature, when minisign is installed,
and its checksum, puts `devflow` in `~/.local/bin` and registers it with the
agent CLIs and IDEs it finds ([integrations](integrations.md)). Its options:

| Option | Does |
|---|---|
| `--tools=claude,codex,…` | register with these tools only |
| `--version=0.6.1` | install this release instead of the newest |
| `--dry-run` | download and verify, then say what would change |
| `--uninstall` | take devflow out of each tool, and remove the binary |

The installer ends by naming the next step: `devflow setup`, in the project.
It is the one step there: it writes the project's `devflow.yaml` and, with
one yes, switches devflow on and sets what the attack needs that it found
(the exploit test command from the project's test runner, the docker image
where docker is here). It asks before each thing it does and never commits.
`devflow doctor` checks the machine and the project.

A release comes out for Linux and Windows first; macOS joins it once its own
tests pass. Until then `install.sh` takes the release before on a Mac, and
`devflow update` there keeps the version it has.

## Windows

```powershell
irm https://raw.githubusercontent.com/jholhewres/devflow/main/install.ps1 | iex
devflow setup
```

`install.ps1` does what `install.sh` does: it takes the newest release with a
Windows build, checks its signature when minisign is installed and its
checksum, puts `devflow.exe` in `%USERPROFILE%\.local\bin`, adds that folder
to your own `PATH` and registers devflow with the tools it finds. Its options
are `-Tools`, `-Version`, `-BinDir`, `-From`, `-NoRegister`, `-DryRun` and
`-Uninstall`:

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/jholhewres/devflow/main/install.ps1))) -DryRun
```

It is native, for x86_64, and runs from cmd, PowerShell and Git Bash. It needs
[Git for Windows](https://git-scm.com/download/win): a check is a line of
`sh` on every system, and runs in the `sh` that comes with it.

| On Windows | |
|---|---|
| Work items, plan, checks, evidence, gate, the Stop hook | as elsewhere |
| A check past its time | ended with everything it started |
| Reviewers | `claude` and `codex`; the others take their prompt as an argument, which Windows cuts, so they are refused |
| `devflow update` | as elsewhere; the version before stays as `devflow.exe.prev` |
| The attack | does not run: there is no sandbox for it yet, and no exploit runs without one |

The attack is refused with that reason, `doctor` and `status` say it, and it
never counts as an approval. So an item it is due on (`stages.attack.run`)
stays held on Windows. An attack counts on the machine that ran it, so attack
the item and finish it on Linux or macOS, or change `stages.attack.run`.

The key `devflow jev setup` keeps is guarded by your user profile's own
permissions, not by a mode of its file.

## Updates

devflow keeps itself current. Each time an agent CLI starts `devflow mcp`, a
background thread asks GitHub for the latest release and installs a newer
one over the binary:

- the release's `checksums.txt` must carry a minisign signature by devflow's
  release key, which is built into the binary, before anything in it is
  read; a release with no signature, or another key's, is refused and the
  binary stays as it was;
- the archive must match that `checksums.txt`, and the new binary must run
  before it replaces the old one, which is kept beside it with `.prev`;
- the Claude Code plugin is brought to the same version;
- the server answers at once; offline, it logs one line and carries on, and
  the next start runs the new version.

`devflow update` does it now (`--check` only looks, `--json` answers in one
line). `DEVFLOW_NO_UPDATE=1` switches it off, and a build from a checkout
never replaces itself.

## Checking a release by hand

Each release from 0.8.0 on signs its `checksums.txt` with devflow's release
key, `release.pub` in the repository:

```text
RWQTOZOiXgGYDBHQBCICVyR3H11ac+vgPI4/NBDBaU4J6VG5DKz8RwT5
```

The release workflow signs it and verifies the signature against
`release.pub` before it publishes. A signature attests that a run of the
repository's workflows that held the key signed it, not which commit it
built. The key is kept today as a repository secret, and moving it into
a protected `release` environment is the recommended control:
[SECURITY.md](../SECURITY.md) says what each guards and what it does not.
To check a download yourself, with
[minisign](https://jedisct1.github.io/minisign/) installed:

```sh
base=https://github.com/jholhewres/devflow/releases/download/v0.8.0
curl -fsSL -O "$base/checksums.txt" -O "$base/checksums.txt.minisig"
minisign -Vm checksums.txt -P RWQTOZOiXgGYDBHQBCICVyR3H11ac+vgPI4/NBDBaU4J6VG5DKz8RwT5
sha256sum -c --ignore-missing checksums.txt
```

`install.sh` does the same when minisign is on your `PATH`, and refuses a
release whose signature does not hold. Without minisign it says, in one
line, that the signature was not checked. Releases before 0.8.0 are not
signed: one pinned with `--version` says so in one line and goes on by its
checksum alone; one from 0.8.0 on with no signature is refused, and so is
an unsigned one learned as the latest, so a latest never leads down to an
unsigned release.
