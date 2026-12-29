//! The `gopass` CLI, the only thing that decrypts. Pasaporte never reads a key
//! or speaks OpenPGP itself: gopass and gpg-agent do, with the person's own
//! pinentry.
//!
//! Every call runs with no stdin, reads both pipes as they fill, and ends
//! after a time limit, so a GUI never hangs on a prompt nobody can see.

use std::env;
use std::ffi::{OsStr, OsString};
use std::io::{self, Read};
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::store;

/// Long enough to type a passphrase into pinentry.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(120);
const POLL: Duration = Duration::from_millis(20);
/// Overrides where the binary is looked for.
pub const BINARY_ENV: &str = "PASAPORTE_GOPASS";

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("gopass was not found; install it or set {BINARY_ENV}")]
    NotFound,
    #[error("gopass did not answer within {} seconds", .0.as_secs())]
    Timeout(Duration),
    #[error("gopass failed ({status}): {message}")]
    Failed { status: ExitStatus, message: String },
    #[error("gopass printed text that is not UTF-8")]
    NotUtf8,
    #[error("could not run gopass: {0}")]
    Io(#[from] io::Error),
}

#[derive(Clone, Debug)]
pub struct Gopass {
    program: PathBuf,
    envs: Vec<(OsString, OsString)>,
    timeout: Duration,
}

impl Gopass {
    /// gopass from `$PASAPORTE_GOPASS`, then `$PATH`, then the usual install
    /// folders a desktop session's `$PATH` may lack.
    pub fn find() -> Result<Self, Error> {
        if let Some(program) = env::var_os(BINARY_ENV) {
            return Ok(Self::at(program));
        }
        let path = env::var_os("PATH");
        search_dirs(path.as_deref(), env::var_os("HOME").map(PathBuf::from))
            .map(|dir| dir.join("gopass"))
            .find(|path| path.is_file())
            .map(Self::at)
            .ok_or(Error::NotFound)
    }

    pub fn at(program: impl Into<PathBuf>) -> Self {
        Self { program: program.into(), envs: Vec::new(), timeout: DEFAULT_TIMEOUT }
    }

    /// Sets a variable for every call, such as `GNUPGHOME` in a test.
    #[must_use]
    pub fn env(mut self, key: impl AsRef<OsStr>, value: impl AsRef<OsStr>) -> Self {
        self.envs.push((key.as_ref().to_owned(), value.as_ref().to_owned()));
        self
    }

    #[must_use]
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// The decrypted text of [name], exactly as stored.
    pub fn show(&self, name: &str) -> Result<String, Error> {
        self.run(&["show", "--unsafe", "--noparsing", "--nofuzzysearch", "--nosync", "--", name])
    }

    /// The root store's folder, from gopass's own config.
    pub fn store_dir(&self) -> Result<PathBuf, Error> {
        let printed = self.run(&["config", "mounts.path"])?;
        // gopass writes `~` for the home folder it uses: GOPASS_HOMEDIR when set.
        let home = self.var("GOPASS_HOMEDIR").or_else(|| self.var("HOME")).map_or_else(PathBuf::new, PathBuf::from);
        Ok(store::expand_home(printed.trim(), &home))
    }

    fn var(&self, key: &str) -> Option<OsString> {
        self.envs.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v.clone()).or_else(|| env::var_os(key))
    }

    fn run(&self, args: &[&str]) -> Result<String, Error> {
        let mut command = Command::new(&self.program);
        // Its own process group, so a timeout also ends the gpg it started,
        // which holds its pipes open. pinentry is not in the group: gpg-agent
        // starts it, so it stays until the person answers it or gpg-agent
        // ends it.
        #[cfg(unix)]
        std::os::unix::process::CommandExt::process_group(&mut command, 0);
        let mut child = command
            .args(args)
            .envs(self.envs.iter().map(|(k, v)| (k, v)))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| if e.kind() == io::ErrorKind::NotFound { Error::NotFound } else { Error::Io(e) })?;
        let stdout = drain(child.stdout.take());
        let stderr = drain(child.stderr.take());
        let status = wait(&mut child, self.timeout)?;
        let stdout = stdout.join().expect("the reader thread does not panic")?;
        let stderr = stderr.join().expect("the reader thread does not panic")?;
        if !status.success() {
            let message = String::from_utf8_lossy(&stderr).trim().to_owned();
            return Err(Error::Failed { status, message });
        }
        String::from_utf8(stdout).map_err(|_| Error::NotUtf8)
    }
}

/// The folders to look for gopass in: `$PATH`'s, then the usual install
/// folders. Only absolute ones: an empty or relative part of `$PATH` would
/// find a `gopass` in whatever folder the app was started from.
fn search_dirs(path: Option<&OsStr>, home: Option<PathBuf>) -> impl Iterator<Item = PathBuf> {
    let extra = ["/usr/local/bin", "/usr/bin"]
        .map(PathBuf::from)
        .into_iter()
        .chain(home.into_iter().flat_map(|home| [home.join("go/bin"), home.join(".local/bin"), home.join(".nix-profile/bin")]));
    path.into_iter().flat_map(env::split_paths).chain(extra).filter(|dir| dir.is_absolute())
}

fn drain(pipe: Option<impl Read + Send + 'static>) -> thread::JoinHandle<io::Result<Vec<u8>>> {
    thread::spawn(move || {
        let mut bytes = Vec::new();
        if let Some(mut pipe) = pipe {
            pipe.read_to_end(&mut bytes)?;
        }
        Ok(bytes)
    })
}

fn wait(child: &mut Child, timeout: Duration) -> Result<ExitStatus, Error> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if Instant::now() >= deadline {
            kill_group(child);
            child.wait()?;
            return Err(Error::Timeout(timeout));
        }
        thread::sleep(POLL);
    }
}

fn kill_group(child: &mut Child) {
    #[cfg(unix)]
    if let Ok(group) = i32::try_from(child.id())
        && nix::sys::signal::killpg(nix::unistd::Pid::from_raw(group), nix::sys::signal::Signal::SIGKILL).is_ok()
    {
        return;
    }
    // The process may have ended on its own already; waiting tells.
    let _ = child.kill();
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::io::Write as _;
    use std::path::Path;

    /// A stand-in for gopass: a shell script with the given body.
    fn script(dir: &Path, body: &str) -> Gopass {
        let path = dir.join("gopass");
        // A shell writes the file, not this process: a test on another thread
        // that forks while the file is open here would keep it open, and Linux
        // then refuses to run it ("Text file busy").
        let mut writer =
            Command::new("/bin/sh").args(["-c", r#"cat > "$0" && chmod 755 "$0""#]).arg(&path).stdin(Stdio::piped()).spawn().unwrap();
        writer.stdin.take().unwrap().write_all(format!("#!/bin/sh\n{body}\n").as_bytes()).unwrap();
        assert!(writer.wait().unwrap().success());
        Gopass::at(path)
    }

    #[test]
    fn passes_the_name_after_a_double_dash() {
        let dir = tempfile::tempdir().unwrap();
        let gopass = script(dir.path(), r#"printf '%s|' "$@""#);
        assert_eq!(gopass.show("-odd/name").unwrap(), "show|--unsafe|--noparsing|--nofuzzysearch|--nosync|--|-odd/name|");
    }

    #[test]
    fn reports_a_failure_with_its_message() {
        let dir = tempfile::tempdir().unwrap();
        let gopass = script(dir.path(), "echo 'entry is not in the password store' >&2; exit 11");
        let error = gopass.show("x").unwrap_err();
        assert!(matches!(error, Error::Failed { .. }), "{error}");
        assert!(error.to_string().contains("not in the password store"));
    }

    #[test]
    fn ends_a_call_that_hangs() {
        let dir = tempfile::tempdir().unwrap();
        let gopass = script(dir.path(), "sleep 30; echo late").timeout(Duration::from_millis(200));
        let started = Instant::now();
        assert!(matches!(gopass.show("x"), Err(Error::Timeout(_))));
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn never_waits_on_stdin() {
        let dir = tempfile::tempdir().unwrap();
        let gopass = script(dir.path(), "cat; echo done").timeout(Duration::from_secs(30));
        assert_eq!(gopass.show("x").unwrap(), "done\n");
    }

    #[test]
    fn reads_the_store_folder_under_gopass_home() {
        let dir = tempfile::tempdir().unwrap();
        let gopass = script(dir.path(), "echo '~/.local/share/gopass/stores/root'").env("GOPASS_HOMEDIR", "/home/test");
        assert_eq!(gopass.store_dir().unwrap(), PathBuf::from("/home/test/.local/share/gopass/stores/root"));
    }

    #[test]
    fn looks_only_in_absolute_folders() {
        let dirs: Vec<PathBuf> = search_dirs(Some(OsStr::new("/opt/bin::bin:./x")), Some(PathBuf::from("relative-home"))).collect();
        assert_eq!(dirs, [PathBuf::from("/opt/bin"), PathBuf::from("/usr/local/bin"), PathBuf::from("/usr/bin")]);
    }

    #[test]
    fn a_missing_binary_is_not_found() {
        assert!(matches!(Gopass::at("/nonexistent/gopass").show("x"), Err(Error::NotFound)));
    }
}
