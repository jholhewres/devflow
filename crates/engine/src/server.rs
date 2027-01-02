//! A docker on another machine, the person's own choice, where an attack's
//! exploits run instead of here. Nothing is mounted and nothing is written
//! there: the commit, the exploit and the dependencies go as archives
//! through the container's own input, into memory it alone has, and go with
//! it. The container has the limits a local one has, ends itself on time or
//! when this side goes away, and is removed by its name and no other.
//!
//! What the copy leaves out is by name ([`left_out`]): it does not promise
//! the code holds no secret, which is said before the person's yes.

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::sandbox::{Limits, Mount, Seen, Tree};

/// The server as the person named it, and where that led when they did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Server {
    /// `ssh://<alias>`, or a docker context's name.
    pub name: String,
    /// The endpoint docker had for it at the yes: a context that leads
    /// elsewhere since is another server.
    pub endpoint: String,
}

/// How a server is reached.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Via {
    /// The person's own ssh, which runs docker there.
    Ssh { to: String, port: Option<String> },
    /// The docker client here, by a context whose endpoint is TLS.
    Context(String),
}

/// A word of a host, a user or a context: never one ssh or docker would
/// read as a flag.
fn plain_word(word: &str) -> bool {
    word.starts_with(|one: char| one.is_ascii_alphanumeric() || one == '_')
        && word.len() <= 255
        && word
            .chars()
            .all(|one| one.is_ascii_alphanumeric() || "._-".contains(one))
}

/// `ssh://[user@]host[:port]`, each part a plain word.
fn ssh_of(said: &str) -> Result<Via, String> {
    let rest = said
        .strip_prefix("ssh://")
        .ok_or("a server over ssh is `ssh://<alias>`")?;
    let (to, port) = match rest.rsplit_once(':') {
        Some((to, port)) => (to, Some(port)),
        None => (rest, None),
    };
    let named = match to.split_once('@') {
        Some((user, host)) => plain_word(user) && plain_word(host),
        None => plain_word(to),
    };
    let numbered = port.is_none_or(|port| port.parse::<u16>().is_ok_and(|port| port > 0));
    if !named || !numbered {
        return Err(
            "a server over ssh is `ssh://[user@]<alias>[:port]`, of letters, digits, `.`, `_` and `-`"
                .to_owned(),
        );
    }
    Ok(Via::Ssh {
        to: to.to_owned(),
        port: port.map(str::to_owned),
    })
}

/// Whether a docker endpoint is on another machine: a socket here, Colima's,
/// OrbStack's or a rootless one's among them, and a loopback port are not.
pub fn elsewhere(endpoint: &str) -> bool {
    let Some((scheme, rest)) = endpoint.split_once("://") else {
        return false;
    };
    if !["ssh", "tcp", "http", "https"].contains(&scheme) {
        return false;
    }
    let host = rest.split('/').next().unwrap_or_default();
    let host = host.rsplit_once('@').map_or(host, |(_, host)| host);
    let host = match host.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or_default(),
        None => host.split(':').next().unwrap_or_default(),
    };
    let loopback = host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    scheme == "ssh" || !loopback
}

/// `DOCKER_HOST` as docker reads it: an address with no scheme is tcp's.
fn as_docker_reads(host: &str) -> String {
    match host.contains("://") || host.starts_with('/') {
        true => host.to_owned(),
        false => format!("tcp://{host}"),
    }
}

/// The docker endpoint in force here, as its client would read it.
pub fn endpoint_here(docker: &Path) -> Option<String> {
    if let Some(host) = std::env::var("DOCKER_HOST")
        .ok()
        .filter(|at| !at.is_empty())
    {
        return Some(as_docker_reads(&host));
    }
    let mut command = crate::env::command(docker);
    command.args([
        "context",
        "inspect",
        "--format",
        "{{.Endpoints.docker.Host}}",
    ]);
    answered(command, ASKING)
        .ok()
        .map(|said| said.trim().to_owned())
}

impl Server {
    /// The server `name` names, as docker and ssh have it now: refused when
    /// it is no name of one, leads to this machine, or is reached with
    /// nothing to keep the code private on the way.
    pub fn named(name: &str, docker: Option<&Path>) -> Result<Server, String> {
        if name.contains("://") {
            ssh_of(name)?;
            return Ok(Server {
                name: name.to_owned(),
                endpoint: name.to_owned(),
            });
        }
        if !plain_word(name) {
            return Err("a server is `ssh://<alias>` or the name of a docker context".to_owned());
        }
        let docker = docker.ok_or("a docker context needs the docker client here")?;
        let mut command = crate::env::command(docker);
        command.args(["context", "inspect", name]);
        let said = answered(command, ASKING).map_err(|_| {
            format!("docker has no context `{name}`: `docker context ls` names them")
        })?;
        let read: Value = serde_json::from_str(&said).unwrap_or_default();
        let one = &read[0];
        let endpoint = one["Endpoints"]["docker"]["Host"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        if !elsewhere(&endpoint) {
            return Err(format!(
                "the context `{name}` is a docker on this machine, which needs no server"
            ));
        }
        if endpoint.starts_with("ssh://") {
            ssh_of(&endpoint)?;
        } else {
            let kept = one["TLSMaterial"]["docker"]
                .as_array()
                .is_some_and(|files| !files.is_empty());
            if !kept || one["Endpoints"]["docker"]["SkipTLSVerify"] == true {
                return Err(format!(
                    "the context `{name}` reaches its docker without TLS: the code would travel in the clear"
                ));
            }
        }
        Ok(Server {
            name: name.to_owned(),
            endpoint,
        })
    }

    fn via(&self) -> Result<Via, String> {
        match self.endpoint.starts_with("ssh://") {
            true => ssh_of(&self.endpoint),
            false => Ok(Via::Context(self.name.clone())),
        }
    }
}

/// How long a question to the server may take.
const ASKING: Duration = Duration::from_secs(40);
/// How long an image may take to be pulled there.
const PULLING: Duration = Duration::from_secs(20 * 60);
/// How long the copies may take to arrive.
const SENDING: Duration = Duration::from_secs(15 * 60);
/// How long the container has to end once its input closed, and past its
/// time before it ends by itself.
const GRACE: Duration = Duration::from_secs(30);
/// The most a run copies, before it is compressed: it is held in memory.
pub const MOST_COPIED: u64 = 1536 * 1024 * 1024;
/// The most of what a run prints that is kept.
const MOST_SAID: u64 = 32 * 1024 * 1024;
/// The most names of what was left out a report lists.
pub const MOST_LEFT: usize = 20;

/// What `command` printed, within `time`; else why not, with nothing of
/// the server's address in it.
fn answered(mut command: Command, time: Duration) -> Result<String, String> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| err.to_string())?;
    let out = child.stdout.take().map(drained);
    let err = child.stderr.take().map(drained);
    let deadline = Instant::now() + time;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() >= deadline || crate::call::cancelled() => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("it did not answer in time".to_owned());
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            Err(err) => return Err(err.to_string()),
        }
    };
    let text = |read: Option<std::thread::JoinHandle<Vec<u8>>>| {
        let read = read.and_then(|read| read.join().ok()).unwrap_or_default();
        String::from_utf8_lossy(&read).into_owned()
    };
    let (out, err) = (text(out), text(err));
    match status.success() {
        true => Ok(out),
        false => Err(why_not(status.code(), &err)),
    }
}

fn drained(mut from: impl Read + Send + 'static) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut said = Vec::new();
        let _ = Read::by_ref(&mut from)
            .take(MOST_SAID)
            .read_to_end(&mut said);
        // The rest is read and dropped, so the other side never waits on it.
        let _ = std::io::copy(&mut from, &mut std::io::sink());
        said
    })
}

/// What ssh or docker says when the server is not reached, by what devflow
/// calls it: their own lines name its address.
const UNREACHED: [(&str, &str); 9] = [
    (
        "Host key verification failed",
        "its host key is not one this machine knows: connect once with ssh yourself",
    ),
    (
        "Permission denied (",
        "ssh was refused: no key here opens it without a question",
    ),
    ("Could not resolve hostname", "its name does not resolve"),
    ("Connection refused", "the connection was refused"),
    ("timed out", "the connection timed out"),
    ("No route to host", "there is no route to it"),
    (
        "Cannot connect to the Docker daemon",
        "docker does not answer there",
    ),
    ("command not found", "it has no docker client"),
    ("No such image", "it does not have the image"),
];

fn why_not(code: Option<i32>, stderr: &str) -> String {
    UNREACHED
        .iter()
        .find(|(said, _)| stderr.contains(said))
        .map_or_else(
            || format!("its command ended with {}", code.unwrap_or(-1)),
            |(_, why)| (*why).to_owned(),
        )
}

/// What the server's docker is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Facts {
    pub version: String,
    pub os: String,
    pub arch: String,
    pub rootless: bool,
    /// The limits a run needs that it does not hold a container to.
    pub lacks: Vec<&'static str>,
}

/// A server being reached, for one attack: what it is, and the copies of
/// the dependencies its exploits share.
pub struct Reached {
    pub server: Server,
    via: Via,
    ssh: Option<PathBuf>,
    docker: Option<PathBuf>,
    pub facts: Facts,
    shared: Mutex<Option<Shared>>,
    left: Mutex<BTreeSet<String>>,
}

struct Shared {
    /// What they are of, so another commit's are made anew.
    of: String,
    copies: Arc<(Copied, Copied)>,
}

impl std::fmt::Debug for Reached {
    fn fmt(&self, to: &mut std::fmt::Formatter) -> std::fmt::Result {
        // Never its address: this reaches logs.
        to.write_str("Reached")
    }
}

impl PartialEq for Reached {
    fn eq(&self, other: &Self) -> bool {
        self.server == other.server
    }
}

impl Eq for Reached {}

/// The `docker run` of `args` as the server's own shell runs it, its container
/// `name` watched from there: once the input ends, however it did, the
/// container has a few seconds to end and is then removed by its name. So is
/// one still there after `most`, when the input never ends: a connection
/// gone without a word. Nothing in the container reaches this.
fn watched(args: &[String], name: &str, most: Duration) -> String {
    let name = crate::sandbox::quoted(name);
    let run = format!(
        "{{ ( i=0; while [ $i -lt {} ]; do sleep 5; i=$((i+1)); done; docker rm -f {name} ) >/dev/null 2>&1 </dev/null & \
         clock=$!; cat; kill $clock; exec >&-; i=0; while [ $i -lt 10 ] && docker inspect {name} >/dev/null 2>&1; do i=$((i+1)); sleep 0.3 2>/dev/null || sleep 1; done; docker rm -f {name} >/dev/null 2>&1; }} | docker {}",
        most.as_secs() / 5 + 1,
        words(args)
    );
    format!("sh -c {}", crate::sandbox::quoted(&run))
}

/// Each of `args` as one word of a shell.
fn words(args: &[String]) -> String {
    args.iter()
        .map(|arg| crate::sandbox::quoted(arg))
        .collect::<Vec<_>>()
        .join(" ")
}

impl Reached {
    /// The docker of `server` asked what it is, through the clients found on
    /// `path`. A context that leads elsewhere than at the yes is refused.
    pub fn to(server: &Server, path: &std::ffi::OsStr) -> Result<Reached, String> {
        let on_path = |name: &str| crate::env::found_on(path, std::ffi::OsStr::new(name));
        let docker = on_path("docker");
        // Why is not said as it is: it names the context, and this reaches reports.
        let now = Server::named(&server.name, docker.as_deref()).ok();
        if now.as_ref() != Some(server) {
            return Err(
                "the docker context the person chose is gone, or leads to another place than it did then: they choose again with `devflow setup --attack --server <name>`"
                    .to_owned(),
            );
        }
        let via = server.via()?;
        let ssh = on_path("ssh");
        if matches!(via, Via::Ssh { .. }) && ssh.is_none() {
            return Err("ssh is not installed".to_owned());
        }
        let mut reached = Reached {
            server: server.clone(),
            via,
            ssh,
            docker,
            facts: Facts::default(),
            shared: Mutex::new(None),
            left: Mutex::new(BTreeSet::new()),
        };
        let said = reached.asked(&["info", "--format", "{{json .}}"], ASKING)?;
        let info: Value = serde_json::from_str(said.trim())
            .map_err(|_| "its docker did not say what it is".to_owned())?;
        reached.facts = facts_of(&info);
        Ok(reached)
    }

    /// The server's docker client, given `args`, the container `watching`
    /// names watched from there: over ssh with no question
    /// asked, no agent and no port of this machine lent to it, and its host
    /// key held to what the person's ssh knows.
    fn client(&self, args: &[String], watching: Option<(&str, Duration)>) -> Command {
        let mut command = match &self.via {
            Via::Ssh { to, port } => {
                let mut command = Command::new(self.ssh.as_deref().unwrap_or(Path::new("ssh")));
                command.arg("-T");
                for option in [
                    "BatchMode=yes",
                    "ForwardAgent=no",
                    "ForwardX11=no",
                    "ClearAllForwardings=yes",
                    "PermitLocalCommand=no",
                    "ConnectTimeout=15",
                    "ServerAliveInterval=15",
                    "ServerAliveCountMax=3",
                ] {
                    command.args(["-o", option]);
                }
                if let Some(port) = port {
                    command.args(["-p", port]);
                }
                let there = match watching {
                    Some((name, most)) => watched(args, name, most),
                    None => format!("docker {}", words(args)),
                };
                command.args(["--", to, &there]);
                command
            }
            Via::Context(name) => {
                let docker = self.docker.as_deref().unwrap_or(Path::new("docker"));
                let mut command = Command::new(docker);
                command.args(["--context", name]).args(args);
                command
            }
        };
        // Nothing of this machine's environment but what finds the keys.
        command.env_clear();
        for name in ["PATH", "HOME", "USER", "SSH_AUTH_SOCK", "DOCKER_CONFIG"] {
            if let Some(value) = std::env::var_os(name) {
                command.env(name, value);
            }
        }
        command
    }

    /// What of the code and its dependencies stayed here, by name: an
    /// environment file or a key a test may have needed.
    pub fn left(&self) -> Vec<String> {
        let left = self
            .left
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        left.iter().take(MOST_LEFT).cloned().collect()
    }

    fn asked(&self, args: &[&str], time: Duration) -> Result<String, String> {
        let args: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
        answered(self.client(&args, None), time)
    }

    /// Whether the server has `image`.
    pub fn has(&self, image: &str) -> Result<bool, String> {
        match self.asked(&["image", "inspect", "--format", "{{.Os}}", image], ASKING) {
            Ok(_) => Ok(true),
            Err(why) if why == "it does not have the image" => Ok(false),
            Err(why) => Err(why),
        }
    }

    /// Pulls `image` there, where it stays: only on the person's yes.
    pub fn pull(&self, image: &str) -> Result<(), String> {
        self.asked(&["pull", "--quiet", image], PULLING).map(|_| ())
    }

    /// Why no exploit may run there, when one of its limits would not hold.
    pub fn holds(&self) -> Result<(), String> {
        if self.facts.os != "linux" {
            return Err(format!(
                "its docker runs {} containers, not linux",
                self.facts.os
            ));
        }
        match self.facts.lacks.as_slice() {
            [] => Ok(()),
            lacks => Err(format!(
                "its docker cannot hold a container to its {}",
                lacks.join(", ")
            )),
        }
    }
}

fn facts_of(info: &Value) -> Facts {
    let text = |key: &str| info[key].as_str().unwrap_or_default().to_owned();
    let lacks = [
        ("MemoryLimit", "memory"),
        ("PidsLimit", "processes"),
        ("CpuCfsQuota", "processors"),
    ]
    .into_iter()
    .filter(|(key, _)| info[*key] != true)
    .map(|(_, what)| what)
    .collect();
    Facts {
        version: text("ServerVersion"),
        os: text("OSType"),
        arch: arch_of(&text("Architecture")).to_owned(),
        rootless: info["SecurityOptions"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .any(|one| one == "name=rootless" || one.starts_with("name=rootless,")),
        lacks,
    }
}

/// A processor as Rust names it.
fn arch_of(said: &str) -> &str {
    match said {
        "amd64" => "x86_64",
        "arm64" => "aarch64",
        other => other,
    }
}

/// Folders never copied, committed or not: git's own, and where a person's
/// tools keep their keys.
const KEPT_FOLDERS: [&str; 6] = [".git", ".ssh", ".aws", ".gnupg", ".docker", ".kube"];
/// Files never copied: where a tool keeps a token.
const KEPT_FILES: [&str; 14] = [
    ".pgpass",
    ".vault-token",
    ".dev.vars",
    ".my.cnf",
    ".npmrc",
    ".yarnrc.yml",
    ".netrc",
    "_netrc",
    ".pypirc",
    ".git-credentials",
    ".dockercfg",
    "credentials",
    "credentials.json",
    "credentials.toml",
];
/// Files a project keeps its secrets in.
const SECRETS: [&str; 7] = [
    "auth.json",
    ".htpasswd",
    "secrets.json",
    "secrets.yml",
    "secrets.yaml",
    "secrets.toml",
    "service-account.json",
];
/// How a file that holds a key ends.
const KEY_ENDS: [&str; 9] = [
    ".tfstate.backup",
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".jks",
    ".keystore",
    ".ppk",
    ".tfstate",
];

/// Whether an entry named `name` stays here: `.git`, an environment file, a
/// key or a tool's credentials, by its name.
pub fn left_out(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let key = ["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"]
        .iter()
        .any(|one| lower == *one || lower.starts_with(&format!("{one}.")));
    KEPT_FOLDERS.contains(&lower.as_str())
        || KEPT_FILES.contains(&lower.as_str())
        || KEY_ENDS.iter().any(|end| lower.ends_with(end))
        || lower.ends_with(".env")
        || SECRETS.contains(&lower.as_str())
        || lower.starts_with(".env.")
        || lower == ".envrc"
        || key
}

/// What the native files of a copy were built for.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Native {
    /// `<os>/<arch>` of each.
    built: BTreeSet<String>,
    gnu: bool,
    musl: bool,
}

impl Native {
    fn with(mut self, other: &Native) -> Native {
        self.built.extend(other.built.iter().cloned());
        self.gnu |= other.gnu;
        self.musl |= other.musl;
        self
    }

    /// Why none of them runs on a linux of `arch`; a copy with none, or
    /// with one that does, runs.
    fn unfit(&self, arch: &str) -> Option<String> {
        let wanted = format!("linux/{arch}");
        (!self.built.is_empty() && !self.built.contains(&wanted)).then(|| {
            format!(
                "the dependencies here are built for {}, and the server is {wanted}",
                self.built.iter().cloned().collect::<Vec<_>>().join(", ")
            )
        })
    }
}

/// Reads the first bytes of a file for what it was built for.
fn native_of(head: &[u8]) -> Option<String> {
    match head {
        [0x7f, b'E', b'L', b'F', _, order, ..] if head.len() >= 20 => {
            let machine = match order {
                2 => u16::from_be_bytes([head[18], head[19]]),
                _ => u16::from_le_bytes([head[18], head[19]]),
            };
            let arch = match machine {
                62 => "x86_64",
                183 => "aarch64",
                40 => "arm",
                3 => "x86",
                _ => "another processor",
            };
            Some(format!("linux/{arch}"))
        }
        [0xcf, 0xfa, 0xed, 0xfe, 0x07, ..] => Some("macos/x86_64".to_owned()),
        [0xcf, 0xfa, 0xed, 0xfe, 0x0c, ..] => Some("macos/aarch64".to_owned()),
        [0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, count, ..] if *count < 20 => {
            Some("macos/universal".to_owned())
        }
        _ => None,
    }
}

/// An archive made of folders here, compressed, in a file of its own that
/// goes when it does.
#[derive(Debug)]
pub struct Copied {
    at: PathBuf,
    /// Compressed, as sent.
    size: u64,
    /// As it is once there.
    pub whole: u64,
    /// What was left out, by its place in the copy.
    pub left: BTreeSet<String>,
    native: Native,
}

impl Drop for Copied {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.at);
    }
}

/// Which files of a folder a copy takes, by their place in it.
type Takes<'a> = &'a dyn Fn(&Path, bool) -> bool;
/// [`Takes`], made for one cache.
type Owned<'a> = Box<dyn Fn(&Path, bool) -> bool + 'a>;

/// Where a link at `at`, leading to `to`, leads, by name alone: `None` when
/// that is an absolute place or one outside the copy.
fn inside(at: &Path, to: &Path) -> Option<PathBuf> {
    let mut place: Vec<std::ffi::OsString> = at
        .parent()?
        .components()
        .map(|part| part.as_os_str().to_owned())
        .collect();
    for part in to.components() {
        match part {
            Component::Normal(name) => place.push(name.to_owned()),
            Component::CurDir => {}
            Component::ParentDir => {
                place.pop()?;
            }
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(place.iter().collect())
}

/// The folders of `roots` (each where it is here, and its place in the
/// copy) archived at `to`. A link may lead from one folder to another (a
/// package's to the project's), or, `apart`, only inside its own.
fn copied(to: &Path, roots: &[(PathBuf, PathBuf, Takes)], apart: bool) -> Result<Copied, String> {
    let said = |err: std::io::Error| format!("the copy could not be made: {err}");
    if let Some(folder) = to.parent() {
        std::fs::create_dir_all(folder).map_err(said)?;
    }
    let file = std::fs::File::create(to).map_err(said)?;
    let mut done = Copied {
        at: to.to_path_buf(),
        size: 0,
        whole: 0,
        left: BTreeSet::new(),
        native: Native::default(),
    };
    let packed =
        flate2::write::GzEncoder::new(std::io::BufWriter::new(file), flate2::Compression::fast());
    let mut archive = tar::Builder::new(packed);
    archive.follow_symlinks(false);
    for (from, place, takes) in roots {
        let mut folders = vec![PathBuf::new()];
        while let Some(folder) = folders.pop() {
            let mut entries: Vec<std::fs::DirEntry> = std::fs::read_dir(from.join(&folder))
                .map_err(said)?
                .collect::<Result<_, _>>()
                .map_err(said)?;
            entries.sort_by_key(std::fs::DirEntry::file_name);
            for entry in entries {
                let name = entry.file_name();
                let (own, kind) = (folder.join(&name), entry.file_type().map_err(said)?);
                let at = place.join(&own);
                if left_out(&name.to_string_lossy()) {
                    done.left.insert(crate::paths::slashed(&at));
                    continue;
                }
                if !takes(&own, kind.is_dir()) {
                    continue;
                }
                if kind.is_dir() {
                    archive.append_dir(&at, entry.path()).map_err(said)?;
                    folders.push(own);
                } else if kind.is_symlink() {
                    let leads = std::fs::read_link(entry.path()).map_err(said)?;
                    let within =
                        inside(&at, &leads).is_some_and(|leads| !apart || leads.starts_with(place));
                    if !within {
                        done.left.insert(crate::paths::slashed(&at));
                        continue;
                    }
                    let mut header = tar::Header::new_gnu();
                    header.set_entry_type(tar::EntryType::Symlink);
                    header.set_size(0);
                    header.set_mode(0o777);
                    archive
                        .append_link(&mut header, &at, &leads)
                        .map_err(said)?;
                } else if kind.is_file() {
                    let mut file = std::fs::File::open(entry.path()).map_err(said)?;
                    let size = file.metadata().map_err(said)?.len();
                    done.whole += size;
                    if done.whole > MOST_COPIED {
                        return Err(too_big(done.whole));
                    }
                    done.native = std::mem::take(&mut done.native).with(&looked(&mut file, size));
                    archive.append_file(&at, &mut file).map_err(said)?;
                }
            }
        }
    }
    archive
        .into_inner()
        .and_then(flate2::write::GzEncoder::finish)
        .and_then(|mut file| file.flush())
        .map_err(said)?;
    done.size = std::fs::metadata(to).map_err(said)?.len();
    Ok(done)
}

fn too_big(size: u64) -> String {
    format!(
        "the code and its dependencies are over {} MB, the most a run copies to a server ({} MB read so far)",
        MOST_COPIED >> 20,
        size >> 20
    )
}

/// The most of a native file read for the C library it is linked to.
const MOST_NATIVE: u64 = 64 * 1024 * 1024;

/// What a file was built for, when it is native; left at its start.
fn looked(file: &mut std::fs::File, size: u64) -> Native {
    use std::io::{Seek, SeekFrom};
    let mut head = Vec::new();
    let _ = Read::by_ref(file).take(64).read_to_end(&mut head);
    let mut native = Native::default();
    if let Some(built) = native_of(&head) {
        if built.starts_with("linux/") && size <= MOST_NATIVE {
            let mut whole = Vec::new();
            let _ = file.read_to_end(&mut whole);
            let holds = |words: &[u8]| whole.windows(words.len()).any(|part| part == words);
            native.gnu = holds(b"libc.so.6");
            native.musl = holds(b"libc.musl-");
        }
        native.built.insert(built);
    }
    let _ = file.seek(SeekFrom::Start(0));
    native
}

/// The most of a lock read.
const MOST_LOCK: u64 = 16 * 1024 * 1024;

/// What of a cache goes: of cargo's registry, its index and the packages
/// `Cargo.lock` names; of Go's modules, the downloads `go.sum` names. The
/// rest is every project's of this machine.
fn of_lock(tree: &Path) -> Locks {
    // A lock is a file of the commit's own, of a size one is.
    let read = |name: &str| {
        let at = tree.join(name);
        let plain = std::fs::symlink_metadata(&at).is_ok_and(|meta| meta.is_file());
        let read = plain
            .then(|| std::fs::File::open(&at).ok())
            .flatten()
            .and_then(|file| crate::fsguard::read_within(file, MOST_LOCK).ok()?);
        String::from_utf8_lossy(&read.unwrap_or_default()).into_owned()
    };
    let (mut crates, mut commits) = (BTreeSet::new(), BTreeSet::new());
    let mut name = String::new();
    for line in read("Cargo.lock").lines() {
        let value = |key: &str| {
            line.strip_prefix(key)
                .map(|rest| rest.trim().trim_matches('"').to_owned())
        };
        if let Some(said) = value("name = ") {
            name = said;
        } else if let Some(version) = value("version = ") {
            crates.insert(format!("{name}-{version}.crate"));
        } else if let Some(source) = value("source = ").filter(|said| said.starts_with("git+")) {
            if let Some((_, commit)) = source.rsplit_once('#') {
                commits.insert(commit.to_owned());
            }
        }
    }
    let mut modules = BTreeSet::new();
    for line in read("go.sum").lines() {
        let mut words = line.split_whitespace();
        if let (Some(module), Some(version)) = (words.next(), words.next()) {
            let version = version.trim_end_matches("/go.mod");
            modules.insert(format!("{}/@v/{}", escaped(module), escaped(version)));
        }
    }
    Locks {
        crates,
        commits,
        modules,
    }
}

/// What a project's locks name, as the caches keep it.
#[derive(Debug, Default)]
struct Locks {
    /// `<name>-<version>.crate`.
    crates: BTreeSet<String>,
    /// The commit of each git dependency of cargo's.
    commits: BTreeSet<String>,
    /// `<module>/@v/<version>`.
    modules: BTreeSet<String>,
}

/// The repositories of cargo's git folder at `git` the project depends on,
/// each with the checkouts of the commits it names: cargo keeps a checkout by
/// the start of its commit, under its repository's folder. Every other one
/// there is another project's, and may be private.
fn repositories(git: &Path, commits: &BTreeSet<String>) -> BTreeSet<String> {
    let folders = |at: &Path| -> Vec<String> {
        std::fs::read_dir(at)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|entry| entry.file_name().into_string().ok())
            .collect()
    };
    let checkouts = git.join("checkouts");
    let mut named = BTreeSet::new();
    for repository in folders(&checkouts) {
        for short in folders(&checkouts.join(&repository)) {
            if short.len() >= 7 && commits.iter().any(|commit| commit.starts_with(&short)) {
                named.insert(format!("checkouts/{repository}/{short}"));
                named.insert(format!("db/{repository}"));
            }
        }
    }
    named
}

/// A module's path as Go's cache spells it: `!x` for `X`.
fn escaped(module: &str) -> String {
    let mut out = String::new();
    for one in module.chars() {
        if one.is_ascii_uppercase() {
            out.push('!');
        }
        out.push(one.to_ascii_lowercase());
    }
    out
}

/// Whether a cache mounted at `to` gives its file at `own`; `git` is what it
/// gives of cargo's repositories.
fn cache_takes(
    to: &Path,
    own: &Path,
    folder: bool,
    (locks, git): (&Locks, &BTreeSet<String>),
) -> bool {
    let Locks {
        crates, modules, ..
    } = locks;
    let own = crate::paths::slashed(own);
    if to == Path::new(crate::sandbox::CARGO_HOME).join("git") {
        let under = |one: &str, other: &str| {
            one.strip_prefix(other)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        };
        return git
            .iter()
            .any(|named| under(&own, named) || (folder && under(named, &own)));
    }
    if to == Path::new(crate::sandbox::CARGO_HOME).join("registry") {
        return match own.split('/').next() {
            Some("cache") => {
                folder
                    || own
                        .rsplit('/')
                        .next()
                        .is_some_and(|name| crates.contains(name))
            }
            Some("index") => true,
            _ => false,
        };
    }
    if to == Path::new(crate::sandbox::GO_HOME).join("mod") {
        let Some(rest) = own.strip_prefix("cache/download/") else {
            return folder && (own == "cache" || own == "cache/download");
        };
        return match folder {
            true => modules
                .iter()
                .any(|one| one.starts_with(&format!("{rest}/"))),
            false => [".info", ".mod", ".zip", ".ziphash"]
                .iter()
                .filter_map(|end| rest.strip_suffix(end))
                .any(|one| modules.contains(one)),
        };
    }
    true
}

/// What a run on the server gave: how it ended and what it printed, or why
/// it did not run.
pub struct Given {
    pub ended: Ended,
    pub out: Vec<u8>,
    pub err: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ended {
    Exit(i32),
    TimedOut,
    Failed(String),
}

/// One run: the container's name, and what its words start with, which the
/// test cannot know before it runs.
struct Run<'a> {
    name: String,
    nonce: String,
    image: &'a str,
    tree: &'a Path,
    seen: &'a Seen,
    limits: Limits,
    exploit: (&'a str, &'a str),
    command: &'a str,
}

/// What the container's shell does, given the command as `$1`: takes the
/// copies from its input, each of its size to the byte (`head -c` of a small
/// image reads on into the next), then runs the command and says
/// how it ended. The shell is the container's first process, which nothing in
/// it can kill or freeze, and it waits on its input alone, with no process of
/// its own to freeze: this side ends it when the run ended or its time is up,
/// and it closes by itself when this side is gone. The container ends with
/// it. A test that holds that input open is ended from outside ([`watched`]).
/// The clock inside is for this side frozen, not for a hostile test.
fn script(run: &Run, sizes: [u64; 3], wants: Option<&str>) -> String {
    let nonce = &run.nonce;
    let tree = crate::sandbox::quoted(&run.tree.display().to_string());
    let spare = (run.limits.time + GRACE).as_secs();
    let libc = match wants {
        Some("gnu") => "if ls /lib/ld-musl-* >/dev/null 2>&1; then say 'unfit musl'; exit 1; fi\n",
        Some("musl") => {
            "if ! ls /lib/ld-musl-* >/dev/null 2>&1; then say 'unfit gnu'; exit 1; fi\n"
        }
        _ => "",
    };
    let [own, deps, caches] = sizes;
    format!(
        "say() {{ printf '\\n%s %s\\n' '{nonce}' \"$1\" >&2; }}\n\
         export EXTRACT_UNSAFE_SYMLINKS=1\n\
         exact() {{\n\
         [ $(( $1 / 65536 )) = 0 ] || dd bs=65536 count=$(( $1 / 65536 )) iflag=fullblock 2>/dev/null\n\
         [ $(( $1 % 65536 )) = 0 ] || dd bs=$(( $1 % 65536 )) count=1 iflag=fullblock 2>/dev/null\n\
         }}\n\
         take() {{ [ \"$1\" = 0 ] || exact \"$1\" | gzip -dc | tar -xf - -C \"$2\" || {{ say unpacked; exit 1; }}; }}\n\
         {libc}take {own} {tree}\ntake {deps} {tree}\ntake {caches} /\n\
         cd {tree} || exit 1\n\
         trap 'exit 1' USR1\n\
         ( sleep {spare}; kill -USR1 1 ) >/dev/null 2>&1 </dev/null &\n\
         say began\n\
         ( sh -c \"$1\"; say \"ended $?\" ) </dev/null &\n\
         read -r _\n"
    )
}

/// The `docker run` of `run`, its memory the test's own and the copies'.
fn args(run: &Run, script: &str, whole: u64) -> Vec<String> {
    let copied_mb = (whole >> 20) + 64;
    let mut args: Vec<String> = [
        "run",
        "--rm",
        "-i",
        "--pull",
        "never",
        "--name",
        &run.name,
        // What it prints is kept nowhere there.
        "--log-driver",
        "none",
        "--user",
        "65534:65534",
        "--network",
        "none",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--pids-limit",
        "512",
        "--memory",
        &format!("{}m", run.limits.memory_mb + copied_mb),
        "--cpus",
        &run.limits.cpus.to_string(),
        "--tmpfs",
        "/tmp",
    ]
    .iter()
    .map(|one| (*one).to_owned())
    .collect();
    let folders = std::iter::once(run.tree).chain(run.seen.writable.iter().map(PathBuf::as_path));
    for folder in folders {
        args.extend([
            "--tmpfs".to_owned(),
            format!("{}:exec,mode=1777", folder.display()),
        ]);
    }
    let told = [
        (crate::sandbox::EXPLOIT, run.exploit.0),
        (crate::sandbox::EXPLOIT_TEST, run.exploit.1),
        ("HOME", "/tmp"),
    ];
    let own = run
        .seen
        .env
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()));
    for (name, value) in told.into_iter().chain(own) {
        args.extend(["-e".to_owned(), format!("{name}={value}")]);
    }
    args.extend([
        run.image.to_owned(),
        "sh".to_owned(),
        "-c".to_owned(),
        script.to_owned(),
        "sh".to_owned(),
        crate::sandbox::with_prelude(run.seen, run.command),
    ]);
    args
}

/// What a run printed on its error output, and what it said of itself there.
#[derive(Debug, Default)]
struct Told {
    said: Vec<String>,
    /// The test's own: from when it began until it ended.
    rest: Vec<u8>,
    /// What came before it began or after it ended: ssh's and docker's own,
    /// which may name the server. Read for why it did not run, never kept.
    around: Vec<u8>,
}

/// Reads a run's error output as it comes, calling `ended` once it says that
/// it is over, whatever it printed before.
fn listened(from: impl Read, nonce: &str, ended: &dyn Fn()) -> Told {
    use std::io::BufRead;
    /// The longest piece of a line held at once.
    const PIECE: u64 = 64 * 1024;
    let mark = format!("{nonce} ");
    let mut from = std::io::BufReader::new(from);
    let mut told = Told::default();
    loop {
        let mut line = Vec::new();
        let read = Read::by_ref(&mut from)
            .take(PIECE)
            .read_until(b'\n', &mut line);
        if read.is_err() || line.is_empty() {
            return told;
        }
        let text = String::from_utf8_lossy(&line);
        match text.trim_end().strip_prefix(&mark) {
            Some(one) => {
                let over = ["ended ", "unfit ", "unpacked"];
                if over.iter().any(|word| one.starts_with(word)) {
                    ended();
                }
                if told.said.len() < 16 {
                    told.said.push(one.to_owned());
                }
            }
            None => {
                let last = told.said.last().map(String::as_str);
                let part = match last == Some("began") {
                    true => &mut told.rest,
                    false => &mut told.around,
                };
                if (part.len() as u64) < MOST_SAID {
                    part.extend(&line);
                }
            }
        }
    }
}

/// How a run ended, by what it said of itself: one that never said it ended
/// did not run to its end, whatever its client's exit.
fn ended_by(said: &[String], code: Option<i32>, err: &[u8]) -> Ended {
    let last = said.iter().rev();
    if let Some(code) = last
        .clone()
        .find_map(|one| one.strip_prefix("ended ")?.parse().ok())
    {
        return Ended::Exit(code);
    }
    if let Some(libc) = said.iter().find_map(|one| one.strip_prefix("unfit ")) {
        return Ended::Failed(format!(
            "the dependencies here are built for another C library than the image's ({libc})"
        ));
    }
    if said.iter().any(|one| one == "unpacked") {
        return Ended::Failed(
            "the copy could not be unpacked there: its image needs sh, dd, gzip and tar".to_owned(),
        );
    }
    let err = String::from_utf8_lossy(err);
    let why = match said.iter().any(|one| one == "began") {
        true => "the connection was lost while it ran".to_owned(),
        false => why_not(code, &err),
    };
    Ended::Failed(format!("the server did not run it: {why}"))
}

impl Reached {
    /// The dependencies and the caches of `tree`, copied once for all the
    /// exploits of a commit.
    fn shared(&self, tree: &Tree, seen: &Seen) -> Result<Arc<(Copied, Copied)>, String> {
        let locks = of_lock(&tree.at);
        let place = |mount: &Mount| mount.to.strip_prefix(&tree.at).map(Path::to_path_buf);
        let deps: Vec<(PathBuf, PathBuf)> = seen
            .deps
            .iter()
            .filter_map(|mount| Some((mount.from.clone(), place(mount).ok()?)))
            .collect();
        let of = {
            let caches: Vec<(&Path, &Path)> = seen
                .caches
                .iter()
                .map(|mount| (mount.from.as_path(), mount.to.as_path()))
                .collect();
            let all = format!("{deps:?} {caches:?} {locks:?}");
            format!("{:x}", Sha256::digest(all.as_bytes()))
        };
        let mut kept = self
            .shared
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(shared) = kept.as_ref().filter(|shared| shared.of == of) {
            return Ok(shared.copies.clone());
        }
        let whole = |_: &Path, _: bool| true;
        let roots: Vec<(PathBuf, PathBuf, Takes)> = deps
            .into_iter()
            .map(|(from, to)| (from, to, &whole as Takes))
            .collect();
        let own = copied(&beside(&tree.at, "deps"), &roots, false)?;
        let git: Vec<BTreeSet<String>> = seen
            .caches
            .iter()
            .map(|mount| repositories(&mount.from, &locks.commits))
            .collect();
        let takes: Vec<Owned> = seen
            .caches
            .iter()
            .zip(&git)
            .map(|(mount, git)| {
                let locks = &locks;
                let takes = move |own: &Path, folder: bool| {
                    cache_takes(&mount.to, own, folder, (locks, git))
                };
                Box::new(takes) as Owned
            })
            .collect();
        let roots: Vec<(PathBuf, PathBuf, Takes)> = seen
            .caches
            .iter()
            .zip(&takes)
            .map(|(mount, takes)| {
                let to = mount.to.strip_prefix("/").unwrap_or(&mount.to);
                (
                    mount.from.clone(),
                    to.to_path_buf(),
                    takes.as_ref() as Takes,
                )
            })
            .collect();
        let caches = copied(&beside(&tree.at, "caches"), &roots, true)?;
        let copies = Arc::new((own, caches));
        *kept = Some(Shared {
            of,
            copies: copies.clone(),
        });
        Ok(copies)
    }

    /// `command` run there on a copy of `tree`, and what of the code was
    /// left out of it.
    pub fn run(
        &self,
        image: &str,
        tree: &Tree,
        seen: &Seen,
        command: &str,
        exploit: (&str, &str),
        limits: Limits,
    ) -> Given {
        let failed = |why: String| Given {
            ended: Ended::Failed(why),
            out: Vec::new(),
            err: Vec::new(),
        };
        let dep_places: Vec<PathBuf> = seen
            .deps
            .iter()
            .filter_map(|mount| mount.to.strip_prefix(&tree.at).ok())
            .map(Path::to_path_buf)
            .collect();
        // A dependency's own folder comes with the dependencies.
        let takes = |own: &Path, _: bool| !dep_places.iter().any(|place| place == own);
        let root = (tree.at.clone(), PathBuf::new(), &takes as Takes);
        let copies = self
            .shared(tree, seen)
            .and_then(|shared| Ok((copied(&beside(&tree.at, "code"), &[root], false)?, shared)));
        let (own, shared) = match copies {
            Ok(copies) => copies,
            Err(why) => return failed(why),
        };
        // A worktree's own `.git` is no file of the project.
        let left = own
            .left
            .iter()
            .chain(&shared.0.left)
            .filter(|one| *one != ".git")
            .cloned();
        self.left
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend(left);
        let whole = own.whole + shared.0.whole + shared.1.whole;
        if whole > MOST_COPIED {
            return failed(too_big(whole));
        }
        let native = own.native.clone().with(&shared.0.native);
        if let Some(why) = native.unfit(&self.facts.arch) {
            return failed(why);
        }
        let wants = match (native.gnu, native.musl) {
            (true, false) => Some("gnu"),
            (false, true) => Some("musl"),
            _ => None,
        };
        let name = unique("devflow-exploit");
        let run = Run {
            nonce: format!("{:x}", Sha256::digest(name.as_bytes())),
            name,
            image,
            tree: &tree.at,
            seen,
            limits,
            exploit,
            command,
        };
        let script = script(&run, [own.size, shared.0.size, shared.1.size], wants);
        let sent = [own.at.clone(), shared.0.at.clone(), shared.1.at.clone()];
        let given = match self.sent(&args(&run, &script, whole), &sent, &run) {
            Ok(given) => given,
            Err(why) => return failed(why),
        };
        // One that ended by itself is gone by `--rm`; any other is removed by
        // its name, and so is each reached by a context, with no watch there:
        // a test may say it ended and hold its container open.
        if !matches!(given.ended, Ended::Exit(_)) || matches!(self.via, Via::Context(_)) {
            let _ = self.asked(&["rm", "-f", &run.name], ASKING);
        }
        match given.ended {
            // What the client said of it names the server.
            Ended::Failed(why) => failed(why),
            _ => given,
        }
    }

    /// The client started with `args`, its input the files of `sent`, then
    /// kept open until the run says it ended or its time is up.
    fn sent(&self, args: &[String], sent: &[PathBuf], run: &Run) -> Result<Given, String> {
        let most = SENDING + run.limits.time + GRACE;
        let mut command = self.client(args, Some((&run.name, most)));
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut tree = crate::runner::descendants::started(&mut command)
            .map_err(|err| format!("the server's client: {err}"))?;
        let out = tree.child.stdout.take().map(drained);
        let (close, closed) = std::sync::mpsc::channel::<()>();
        let (over, ended) = (Arc::new(AtomicBool::new(false)), close.clone());
        let err = tree.child.stderr.take().map(|err| {
            let (over, nonce) = (over.clone(), run.nonce.clone());
            std::thread::spawn(move || {
                listened(err, &nonce, &|| {
                    over.store(true, Ordering::SeqCst);
                    let _ = ended.send(());
                })
            })
        });
        // The copies, and then nothing until it is closed.
        let arrived = Arc::new(AtomicBool::new(false));
        let input = tree.child.stdin.take();
        let sending = {
            let (files, arrived) = (sent.to_vec(), arrived.clone());
            std::thread::spawn(move || {
                let Some(mut input) = input else { return };
                for file in files {
                    let copied = std::fs::File::open(file)
                        .and_then(|mut file| std::io::copy(&mut file, &mut input));
                    if copied.is_err() {
                        return;
                    }
                }
                let _ = input.flush();
                arrived.store(true, Ordering::SeqCst);
                let _ = closed.recv();
                // A line ends its wait, though something there holds it open.
                let _ = input.write_all(b"\n").and_then(|()| input.flush());
            })
        };
        let time = run.limits.time;
        let mut until = Instant::now() + SENDING;
        let (mut timing, mut late, mut closing) = (false, false, false);
        let code = loop {
            match tree.child.try_wait() {
                Ok(Some(status)) => break status.code(),
                Ok(None) => {}
                Err(err) => return Err(err.to_string()),
            }
            if !timing && arrived.load(Ordering::SeqCst) {
                (timing, until) = (true, Instant::now() + time);
            }
            if !closing && over.load(Ordering::SeqCst) {
                (closing, until) = (true, Instant::now() + GRACE);
            }
            if crate::call::cancelled() || Instant::now() >= until {
                if closing {
                    tree.end();
                    let _ = tree.child.wait();
                    break None;
                }
                let _ = close.send(());
                (late, closing, until) = (true, true, Instant::now() + GRACE);
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        // The client gone, its input is closed for whatever it left.
        let _ = close.send(());
        let told = err.and_then(|err| err.join().ok()).unwrap_or_default();
        let _ = sending.join();
        let began = told.said.iter().any(|one| one == "began");
        Ok(Given {
            ended: match (late, began) {
                // The client's own last words, of a run that never ended, may
                // be among the test's: they name the server.
                (true, true) => {
                    return Ok(Given {
                        ended: Ended::TimedOut,
                        out: out.and_then(|out| out.join().ok()).unwrap_or_default(),
                        err: Vec::new(),
                    })
                }
                (true, false) => {
                    Ended::Failed("the server did not take the copies in time".to_owned())
                }
                _ => ended_by(&told.said, code, &told.around),
            },
            out: out.and_then(|out| out.join().ok()).unwrap_or_default(),
            err: told.rest,
        })
    }
}

fn unique(what: &str) -> String {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    format!(
        "{what}-{}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos())
    )
}

/// A file of this run's beside the worktree, out of it.
fn beside(tree: &Path, what: &str) -> PathBuf {
    let folder = tree.parent().unwrap_or(tree);
    folder.join(format!("{}.tar.gz", unique(what)))
}

#[cfg(test)]
#[path = "server_tests.rs"]
mod tests;
