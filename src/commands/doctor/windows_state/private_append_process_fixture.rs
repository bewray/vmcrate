//! Native libtest subprocess sharing proof in its own already-created scratch root.

use super::*;
use std::io::IsTerminal;
use std::os::windows::ffi::OsStrExt;
use std::process::{Child, Command, Stdio};
use windows_sys::Win32::Foundation::{ERROR_SHARING_VIOLATION, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows_sys::Win32::System::Threading::WaitForSingleObject;

const TEST: &str = "commands::doctor::windows_state::private_child::native_private_child_creation_is_exclusive_and_never_adopts_unknown_evidence";
const ROLE: &str = "VMCRATE_TEST_PRIVATE_LOG_CHILD_ROLE";
const FIXTURE: &str = "VMCRATE_TEST_PRIVATE_LOG_CHILD_FIXTURE";
const ROOT_ID: &str = "VMCRATE_TEST_PRIVATE_LOG_CHILD_ROOT_ID";
const LOGS_ID: &str = "VMCRATE_TEST_PRIVATE_LOG_CHILD_LOGS_ID";
const FILE_ID: &str = "VMCRATE_TEST_PRIVATE_LOG_CHILD_FILE_ID";
const PREFIX: &[u8] = b"before\nafter\nafter release\n";
const CHILD_LINE: &[u8] = b"after child handoff\n";
const FINAL: &[u8] = b"before\nafter\nafter release\nafter child handoff\n";
const START_BYTE: u8 = 0x51;
const WAIT_MS: u32 = 8_000;
const REAP_MS: u32 = 2_000;
const RECEIPT_LIMIT: usize = 4096;

#[derive(Clone, Copy)]
enum Role {
    Refuse,
    Append,
}

impl Role {
    fn encoded(self) -> &'static str {
        match self {
            Self::Refuse => "refuse",
            Self::Append => "append",
        }
    }

    fn receipt(self) -> &'static str {
        match self {
            Self::Refuse => "vmcrate-private-log-child: sharing-refused",
            Self::Append => "vmcrate-private-log-child: verified-append",
        }
    }

    fn decode() -> io::Result<Self> {
        match std::env::var(ROLE).as_deref() {
            Ok("refuse") => Ok(Self::Refuse),
            Ok("append") => Ok(Self::Append),
            _ => Err(unsupported("unexpected private log fixture role")),
        }
    }
}

struct FixtureIds {
    root: DirectoryIdentity,
    logs: DirectoryIdentity,
    file: DirectoryIdentity,
}

fn encode_id(id: &DirectoryIdentity) -> String {
    format!(
        "{:016x}{:032x}",
        id.volume_serial,
        u128::from_be_bytes(id.file_id),
    )
}

fn decode_id(variable: &str) -> io::Result<DirectoryIdentity> {
    let bad_id = || unsupported("invalid private log fixture identity");
    let text = std::env::var(variable).map_err(|_| bad_id())?;
    if text.len() != 48 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(bad_id());
    }
    let volume_serial = u64::from_str_radix(&text[..16], 16).map_err(|_| bad_id())?;
    let file_id = u128::from_str_radix(&text[16..], 16)
        .map_err(|_| bad_id())?
        .to_be_bytes();
    if file_id == [0; 16] {
        return Err(bad_id());
    }
    Ok(DirectoryIdentity {
        volume_serial,
        file_id,
    })
}

fn fixture_component(path: &Path) -> io::Result<&str> {
    let raw = path
        .file_name()
        .and_then(|component| component.to_str())
        .ok_or_else(|| unsupported("missing private log fixture component"))?;
    ChildName::parse(raw)?;
    let (parent, nonce) = raw
        .strip_prefix("vmcrate-private-child-")
        .and_then(|rest| rest.split_once('-'))
        .ok_or_else(|| unsupported("unexpected private log fixture component"))?;
    if parent.parse::<u32>().ok().filter(|pid| *pid != 0).is_none()
        || nonce.parse::<u128>().ok().filter(|n| *n != 0).is_none()
    {
        return Err(unsupported("invalid private log fixture component"));
    }
    Ok(raw)
}

pub(in super::super) fn is_child() -> bool {
    std::env::var_os(ROLE).is_some()
}

pub(in super::super) fn run_child() -> io::Result<()> {
    // At most one byte plus the EOF check. The parent always closes the
    // anonymous writer, with a process-handle deadline for any failed child.
    let role = Role::decode()?;
    let stdin = io::stdin();
    if stdin.is_terminal() {
        return Err(unsupported(
            "private log fixture child requires anonymous input",
        ));
    }
    let mut gate = [0];
    let mut input = stdin.lock();
    input.read_exact(&mut gate)?;
    if gate != [START_BYTE] || input.read(&mut gate)? != 0 {
        return Err(unsupported("missing exact private log fixture handoff"));
    }
    let ids = FixtureIds {
        root: decode_id(ROOT_ID)?,
        logs: decode_id(LOGS_ID)?,
        file: decode_id(FILE_ID)?,
    };
    let scratch =
        std::env::var_os("RUNNER_TEMP").ok_or_else(|| unsupported("runner scratch required"))?;
    let name =
        std::env::var(FIXTURE).map_err(|_| unsupported("missing private log fixture component"))?;
    let parsed = Path::new(&scratch);
    if parse_explicit_dos(parsed)?.children.is_empty() || scratch.encode_wide().count() > 1024 {
        return Err(unsupported("invalid private log scratch anchor"));
    }
    // Reject malformed namespace before constructing the joined directory.
    ChildName::parse(&name)?;
    let fixture = parsed.join(&name);
    if fixture_component(&fixture)? != name {
        return Err(unsupported("private log fixture component not exact"));
    }

    // Child opens existing only; it requests no directory creation access.
    let walk = HeldWalk::open_with_leaf_access(parse_explicit_dos(&fixture)?, READ_CONTROL)?;
    let root = PrivateParentForCreate {
        checked: VerifiedPrivateDirectory::verify(walk)
            .map_err(|_| unsupported("child could not verify fixture root"))?,
    };
    let user = process_user()?;
    let directory = root.parent_still_private(&user)?;
    if directory.identity != ids.root {
        return Err(unsupported("child fixture root identity not exact"));
    }
    let fixed_logs = ChildName::parse("logs")?;
    let logs_dir = open_directory(
        DirectoryName::Child {
            parent: directory,
            name: &fixed_logs.0,
        },
        READ_CONTROL,
    )?;
    let checked = PrivateLogsDirectory {
        child: root.prove_child(&fixed_logs, logs_dir, &user)?,
        origin: LogOrigin::Existing,
    };
    let logs = PrivateLogs { checked: &checked };
    let held = logs.checked_directory(&user)?;
    if held.identity != ids.logs {
        return Err(unsupported("child logs identity not exact"));
    }
    let leaf = LogLeaf::Audit;
    match role {
        Role::Refuse => {
            if open_append_only(held, leaf)
                .err()
                .and_then(|error| error.raw_os_error())
                != Some(ERROR_SHARING_VIOLATION as i32)
            {
                return Err(unsupported("child did not observe native sharing refusal"));
            }
            if !matches!(
                logs.append_with_fixture_proof(leaf, CHILD_LINE, |_, _| {
                    Err(unsupported("refusal-only child cannot issue a write"))
                }),
                Err(AppendError {
                    status: flow::AppendStatus::RefusedBeforeWrite,
                    stage: AppendStage::OpenExisting,
                    ..
                })
            ) {
                return Err(unsupported("typed sharing refusal not verified"));
            }
        }
        Role::Append => {
            let after = logs
                .append_with_fixture_proof(leaf, CHILD_LINE, |file, length| {
                    let mut before = [0; PREFIX.len()];
                    if *file.identity != ids.file
                        || length != before.len() as u64
                        || !file.prove_same_file(length)?
                    {
                        return Err(unsupported("child append preimage identity not exact"));
                    }
                    file.read_exact_at(0, &mut before)?;
                    if before != PREFIX {
                        return Err(unsupported("child append preimage bytes not exact"));
                    }
                    Ok(())
                })
                .map_err(io::Error::other)?;
            if after != ids.file {
                return Err(unsupported("child append result identity not exact"));
            }
        }
    }
    println!("\n{}", role.receipt());
    Ok(())
}

fn wait_for_exit(child: &mut Child, timeout: u32) -> io::Result<bool> {
    // SAFETY: std owns a live process handle while Child exists. Wait never
    // targets an external process or waits indefinitely.
    match unsafe { WaitForSingleObject(child.as_raw_handle(), timeout) } {
        WAIT_OBJECT_0 => Ok(true),
        WAIT_TIMEOUT => Ok(false),
        _ => Err(unsupported(
            "private log child wait did not return exact status",
        )),
    }
}

fn run_subprocess(scratch: &Path, name: &str, ids: &FixtureIds, role: Role) -> io::Result<()> {
    let system_root =
        std::env::var_os("SystemRoot").ok_or_else(|| unsupported("system root required"))?;
    let mut child = Command::new(std::env::current_exe()?)
        .args([TEST, "--exact", "--test-threads=1", "--nocapture"])
        .env_clear()
        .env("SystemRoot", system_root)
        .env("RUNNER_TEMP", scratch)
        .env(ROLE, role.encoded())
        .env(FIXTURE, name)
        .env(ROOT_ID, encode_id(&ids.root))
        .env(LOGS_ID, encode_id(&ids.logs))
        .env(FILE_ID, encode_id(&ids.file))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    // One byte in a fresh anonymous pipe with no other writers; drop sends
    // EOF before waiting. There is no unbounded output drain or sleep.
    let signaled = child
        .stdin
        .take()
        .is_some_and(|mut pipe| pipe.write_all(&[START_BYTE]).is_ok());
    if !signaled || !matches!(wait_for_exit(&mut child, WAIT_MS), Ok(true)) {
        // Only our exact child, not match-by-name or any user processes.
        let _ = child.kill();
        let reaped = wait_for_exit(&mut child, REAP_MS).unwrap_or(false)
            && child.try_wait().ok().flatten().is_some();
        if !reaped {
            // The native diagnostic runner quarantines an incomplete/crashed
            // harness, rather than starting other tests with possible descendants.
            eprintln!("private log child exit could not be verified; stop diagnostic");
            std::process::abort();
        }
        return Err(unsupported(
            "private log child handoff or bounded wait failed; child reaped",
        ));
    }
    if !child.try_wait()?.is_some_and(|status| status.success()) {
        return Err(unsupported("private log child did not exit successfully"));
    }
    // This exact child runs just one test and cannot spawn descendants. Read
    // only after its process exited, and do not forward its captured output.
    let mut output = Vec::new();
    child
        .stdout
        .take()
        .ok_or_else(|| unsupported("private log child receipt pipe unavailable"))?
        .take(RECEIPT_LIMIT as u64 + 1)
        .read_to_end(&mut output)?;
    if output.len() > RECEIPT_LIMIT {
        return Err(unsupported("private log child receipt exceeded limit"));
    }
    let text = std::str::from_utf8(&output)
        .map_err(|_| unsupported("private log child receipt not UTF-8"))?;
    if text.lines().filter(|line| *line == role.receipt()).count() != 1
        || !text
            .lines()
            .any(|line| line.starts_with("test result: ok. 1 passed; 0 failed;"))
    {
        return Err(unsupported(
            "private log child exact test and phase not confirmed",
        ));
    }
    Ok(())
}

fn check_observation(file: &mut File, expected: &[u8]) -> io::Result<()> {
    let mut bytes = Vec::new();
    file.seek(SeekFrom::Start(0))?;
    file.take(expected.len() as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes != expected {
        return Err(unsupported("parent private log observation did not match"));
    }
    Ok(())
}

pub(in super::super) fn verify_parent(
    path: &Path,
    checked: &PrivateLogsDirectory<'_>,
) -> io::Result<()> {
    let scratch = path
        .parent()
        .ok_or_else(|| unsupported("missing runner scratch anchor"))?;
    let name = fixture_component(path)?;
    if !name.starts_with(&format!("vmcrate-private-child-{}-", std::process::id())) {
        return Err(unsupported(
            "private log fixture not created by this parent",
        ));
    }
    let user = process_user()?;
    let logs = PrivateLogs { checked };
    let directory = logs.checked_directory(&user)?;
    let leaf = LogLeaf::Audit;
    let mut holder = open_append_only(directory, leaf)?;
    let ids = FixtureIds {
        root: copy_identity(&checked.child._parent.parent_still_private(&user)?.identity),
        logs: copy_identity(&directory.identity),
        file: logs.prove_file(leaf, &holder, &user, PREFIX.len() as u64)?,
    };
    check_observation(&mut holder, PREFIX)?;
    run_subprocess(scratch, name, &ids, Role::Refuse)?;
    check_observation(&mut holder, PREFIX)?;
    if logs.prove_file(leaf, &holder, &user, PREFIX.len() as u64)? != ids.file {
        return Err(unsupported(
            "parent private log identity changed during refusal",
        ));
    }
    drop(holder);

    run_subprocess(scratch, name, &ids, Role::Append)?;
    let mut after = open_append_only(directory, leaf)?;
    if logs.prove_file(leaf, &after, &user, FINAL.len() as u64)? != ids.file {
        return Err(unsupported(
            "parent private log identity changed after handoff",
        ));
    }
    check_observation(&mut after, FINAL)
}
