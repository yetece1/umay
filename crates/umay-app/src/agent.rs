//! Starting, reaching and stopping the local agent.
//!
//! Shared by the CLI (`umay unlock`, `umay agent stop`) and the desktop app so
//! both start and talk to the same agent. Nothing here prompts or prints.

use core::fmt;
use std::io::{self, BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
#[cfg(not(windows))]
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use umay_agent::client::{Client, ClientError};
use umay_agent::proto::ErrorCode;

/// Hidden `umay` subcommand that runs the agent.
const AGENT_COMMAND: &str = "__agent";
/// How long a new agent gets to listen.
const START_WAIT: Duration = Duration::from_secs(5);
/// How long a stopping agent gets to go away.
const STOP_WAIT: Duration = Duration::from_secs(5);

/// Why reaching, starting or stopping the agent failed.
///
/// Messages never contain secrets.
#[derive(Debug)]
pub enum AgentFailure {
    /// No agent is listening.
    NotRunning,
    /// The running agent is another build.
    OtherBuild,
    /// The endpoint is not owned by this user.
    WrongOwner,
    /// An agent runs but does not answer at this endpoint.
    Unreachable(PathBuf),
    /// The agent process could not be started; the text is the full message.
    StartFailed(String),
    /// The new agent did not listen in time.
    StartTimeout,
    /// The agent did not go away in time.
    StopTimeout,
    /// The connection broke after the request was sent: the outcome is unknown.
    Lost,
    /// The agent answered with an error.
    Agent {
        /// What kind.
        code: ErrorCode,
        /// Secret-free text for the user.
        message: String,
    },
    /// Before the request was sent.
    Io(io::Error),
}

impl fmt::Display for AgentFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotRunning => f.write_str("the agent is not running"),
            Self::OtherBuild => f.write_str("the running agent is from another Umay build; run `umay agent stop`"),
            Self::WrongOwner => f.write_str("the agent endpoint is not owned by this user; refusing to use it"),
            Self::Unreachable(ep) => write!(
                f,
                "an agent for this state directory is running but cannot be reached at {}; it may have been started \
                 from another login session. End that process, then run `umay unlock` again",
                ep.display()
            ),
            Self::StartFailed(why) => f.write_str(why),
            Self::StartTimeout => f.write_str("the agent did not start in time"),
            Self::StopTimeout => f.write_str("the agent did not stop in time"),
            Self::Lost => f.write_str("the agent stopped before answering; run the command again"),
            Self::Agent { message, .. } => f.write_str(message),
            Self::Io(e) => write!(f, "cannot reach the agent: {e}"),
        }
    }
}

impl std::error::Error for AgentFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<ClientError> for AgentFailure {
    fn from(e: ClientError) -> Self {
        match e {
            ClientError::NotRunning => Self::NotRunning,
            ClientError::WrongOwner => Self::WrongOwner,
            ClientError::VersionMismatch { .. } => Self::OtherBuild,
            ClientError::Lost => Self::Lost,
            ClientError::Agent { code, message } => Self::Agent { code, message },
            ClientError::Io(e) => Self::Io(e),
        }
    }
}

/// What [`AgentLauncher::spawn`] found.
enum Spawned {
    /// The new agent listens.
    Ready,
    /// Another agent holds the instance lock (one started at the same time,
    /// or one still shutting down).
    AlreadyRunning,
}

/// Finds, starts and talks to the agent of one `umay` executable.
#[derive(Debug, Clone)]
pub struct AgentLauncher {
    /// The `umay` binary to spawn and to hash for the build id.
    pub exe: PathBuf,
    /// Start the agent with the file Secret Key store.
    pub file_store: bool,
}

impl AgentLauncher {
    /// The build id of [`Self::exe`].
    #[must_use]
    pub fn build(&self) -> String {
        umay_agent::build::build_id(&self.exe)
    }

    /// Connects to a running agent of this build; `Ok(None)` if none runs.
    ///
    /// # Errors
    /// Another build runs, the endpoint is not ours, or it cannot be reached.
    pub fn connect(&self, dir: &Path) -> Result<Option<Client>, AgentFailure> {
        match Client::connect(dir, &self.build()) {
            Ok(c) => Ok(Some(c)),
            Err(ClientError::NotRunning) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Connects to the agent, starting one if none runs. The agent takes its
    /// idle lock from the unlocked vaults' settings; `umay unlock --idle`
    /// passes an override with the `Unlock` request, never at start.
    ///
    /// # Errors
    /// The agent cannot be started or reached.
    pub fn connect_or_start(&self, dir: &Path) -> Result<Client, AgentFailure> {
        if let Some(c) = self.connect(dir)? {
            return Ok(c);
        }
        match self.spawn(dir)? {
            Spawned::Ready => Ok(Client::connect(dir, &self.build())?),
            Spawned::AlreadyRunning => self.wait_for_other_agent(dir),
        }
    }

    /// Starts `umay __agent` for `dir` and waits until it listens.
    fn spawn(&self, dir: &Path) -> Result<Spawned, AgentFailure> {
        if !self.exe.is_file() {
            return Err(AgentFailure::StartFailed(format!("cannot start the agent: {} not found", self.exe.display())));
        }
        let store = if self.file_store { "file" } else { "auto" };
        let stdout =
            self.start(dir, store).map_err(|e| AgentFailure::StartFailed(format!("cannot start the agent: {e}")))?;
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut line = String::new();
            let _ = BufReader::new(stdout).take(1024).read_line(&mut line);
            let _ = tx.send(line);
        });
        let line = rx.recv_timeout(START_WAIT).map_err(|_| AgentFailure::StartTimeout)?;
        match line.trim_end() {
            "ready" => Ok(Spawned::Ready),
            other if other.strip_prefix("error: ") == Some(&umay_sys::ipc::BindError::AlreadyRunning.to_string()) => {
                Ok(Spawned::AlreadyRunning)
            }
            other => {
                let why = other.strip_prefix("error: ").unwrap_or("it exited");
                Err(AgentFailure::StartFailed(format!("the agent could not start: {why}")))
            }
        }
    }

    /// Starts the agent process and returns the read end of its stdout.
    /// Unix: no `process_group(0)`: a group leader cannot call `setsid()`,
    /// which the agent does first thing to leave the terminal's session.
    #[cfg(not(windows))]
    fn start(&self, dir: &Path, store: &str) -> io::Result<std::process::ChildStdout> {
        let mut child = Command::new(&self.exe)
            .arg("--state-dir")
            .arg(dir)
            .args(["--secret-store", store, AGENT_COMMAND])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        child.stdout.take().ok_or_else(|| io::Error::other("the agent has no output pipe"))
    }

    /// Starts the agent process and returns the read end of its stdout.
    /// Windows: detached, with mitigation policies in effect from creation
    /// (`THREAT_MODEL.md` §9.1); stdout is the only handle it inherits.
    #[cfg(windows)]
    fn start(&self, dir: &Path, store: &str) -> io::Result<std::fs::File> {
        use std::ffi::OsStr;
        let args = [
            OsStr::new("--state-dir"),
            dir.as_os_str(),
            OsStr::new("--secret-store"),
            OsStr::new(store),
            OsStr::new(AGENT_COMMAND),
        ];
        Ok(umay_sys::process::spawn_hardened(&self.exe, &args)?.stdout)
    }

    /// Another agent took the instance lock first: connect to it once it
    /// listens. If it was shutting down instead (`umay agent stop` just
    /// before), the lock is free again by half-time and a new agent is started.
    fn wait_for_other_agent(&self, dir: &Path) -> Result<Client, AgentFailure> {
        let start = Instant::now();
        let mut retried = false;
        while start.elapsed() < START_WAIT {
            match Client::connect(dir, &self.build()) {
                Ok(c) => return Ok(c),
                Err(ClientError::NotRunning) => {}
                Err(e) => return Err(e.into()),
            }
            if !retried && start.elapsed() >= START_WAIT / 2 {
                retried = true;
                if let Spawned::Ready = self.spawn(dir)? {
                    return Ok(Client::connect(dir, &self.build())?);
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let ep = umay_sys::ipc::Endpoint::for_state_dir(dir).map_err(AgentFailure::Io)?;
        Err(AgentFailure::Unreachable(PathBuf::from(ep.display())))
    }
}

/// Asks any agent for this state directory to stop, then waits until its
/// endpoint is gone. `Ok(false)`: no agent was running.
///
/// # Errors
/// The agent cannot be reached or does not go away in time.
pub fn stop_and_wait(dir: &Path) -> Result<bool, AgentFailure> {
    if !Client::stop_any(dir)? {
        return Ok(false);
    }
    // Wait until the endpoint is gone, so the next command sees a consistent
    // state. Only a bare connect: no request to a dying agent.
    let ep = umay_sys::ipc::Endpoint::for_state_dir(dir).map_err(AgentFailure::Io)?;
    let deadline = Instant::now() + STOP_WAIT;
    while !matches!(umay_sys::ipc::Stream::connect(&ep), Err(umay_sys::ipc::ConnectError::NotRunning)) {
        if Instant::now() >= deadline {
            return Err(AgentFailure::StopTimeout);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fresh short-lived state directory (socket paths are length-limited).
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("umay-app-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn stop_and_wait_when_not_running_is_false() {
        let dir = TempDir::new("stop");
        assert!(!stop_and_wait(&dir.0).unwrap());
    }

    #[test]
    fn connect_or_start_with_missing_exe_fails_clearly() {
        let dir = TempDir::new("exe");
        let launcher = AgentLauncher { exe: dir.0.join("no-such-umay"), file_store: true };
        let err = launcher.connect_or_start(&dir.0).unwrap_err();
        assert!(matches!(err, AgentFailure::StartFailed(_)), "{err}");
        assert!(err.to_string().contains("not found"));
    }
}
