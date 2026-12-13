//! Guest-to-guest networking for compose links: managed `/etc/hosts` blocks so
//! linked VMs can reach each other by name, plus an optional ssh-key pairing.
//!
//! On Tart, sibling VMs share a reachable NAT network; vmcrate supplies stable
//! names and optional SSH trust. This does not use nested virtualization,
//! whose availability depends on the host and hypervisor. Vetu's default
//! networking is host-local, so vmcrate does not claim peer networking there.
//!
//! The hosts block follows the same managed-markers approach as `sshconfig.rs`
//! (`# BEGIN/END vmcrate-managed`), is updated in place (`cat > /etc/hosts`)
//! so owner and permissions of the original file survive, and never contains
//! secrets — only IPs and VM names.

use crate::compose::Compose;
use crate::config::Config;
use crate::state::State;
use crate::ui;
use anyhow::{Context, Result, bail};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};

const BEGIN: &str = "# BEGIN vmcrate-managed (guest hosts)";
const END: &str = "# END vmcrate-managed (guest hosts)";
const SUFFIX: &str = ".vmcrate.local";

/// One linked VM as seen from another guest.
#[derive(Debug, Clone)]
pub struct Peer {
    /// the full tart VM name (myproj-lin)
    pub full: String,
    /// the compose-level name (lin)
    pub short: String,
    /// the guest IP from the .conf (empty while down)
    pub ip: String,
}

/// The links map: full VM name → its peers. A declared link works in both
/// directions — each side gets the other in its hosts block.
/// Build the bidirectional peer map for declared compose links.
pub fn links_map(compose: &Compose, cfg: &Config, state: &State) -> BTreeMap<String, Vec<Peer>> {
    let mut map: BTreeMap<String, Vec<Peer>> = BTreeMap::new();
    let ip_of = |full: &str| state.conf_value(full, "IP", "").unwrap_or_default();
    for spec in &compose.vms {
        let full = compose.full_name(cfg, spec);
        for peer in &spec.links {
            let Some(peer_spec) = compose.vms.iter().find(|s| s.name == *peer) else {
                continue; // validate() already rejects unknown names
            };
            let peer_full = compose.full_name(cfg, peer_spec);
            let entry = map.entry(full.clone()).or_default();
            if !entry.iter().any(|p| p.full == peer_full) {
                entry.push(Peer {
                    short: peer.clone(),
                    full: peer_full.clone(),
                    ip: ip_of(&peer_full),
                });
            }
            let back = map.entry(peer_full).or_default();
            if !back.iter().any(|p| p.full == full) {
                back.push(Peer {
                    short: spec.name.clone(),
                    full: full.clone(),
                    ip: ip_of(&full),
                });
            }
        }
    }
    map
}

/// The managed block for one guest: one line per peer, two aliases each.
/// Render the managed hosts block for peers with known IP addresses.
pub fn block_for(peers: &[Peer]) -> String {
    let mut s = String::from(BEGIN);
    s.push('\n');
    for p in peers {
        if p.ip.is_empty() {
            continue; // a down peer gets no line — sync again after it comes up
        }
        s.push_str(&format!(
            "{} {}{} {}{}\n",
            p.ip, p.full, SUFFIX, p.short, SUFFIX
        ));
    }
    s.push_str(END);
    s
}

/// Replace (or insert) the managed block in a hosts file.
fn replace_block(existing: &str, new_block: &str) -> String {
    let lines: Vec<&str> = existing.lines().collect();
    let begin = lines.iter().position(|l| l.starts_with(BEGIN));
    let end = lines.iter().position(|l| l.starts_with(END));
    let mut kept: Vec<String> = match (begin, end) {
        (Some(b), Some(e)) if b < e => lines
            .iter()
            .enumerate()
            .filter(|(i, _)| *i < b || *i > e)
            .map(|(_, l)| l.to_string())
            .collect(),
        _ => lines.iter().map(|l| l.to_string()).collect(),
    };
    // trailing blank lines would grow on every rewrite — keep the output
    // deterministic so a second sync is a no-op
    while kept.last().map(|l| l.trim().is_empty()).unwrap_or(false) {
        kept.pop();
    }
    let mut out = kept.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    out.push_str(new_block);
    out.push('\n');
    out
}

/// BatchMode ssh with captured stdout (the key must be installed already).
fn ssh_read(cfg: &Config, state: &State, vm: &str, remote: &str) -> Result<String> {
    let ip = crate::api::vm_ip(cfg, vm).unwrap_or_default();
    if ip.is_empty() {
        bail!("VM '{vm}' is not running or has no IP");
    }
    let user = state.conf_value(vm, "SSH_USER", "")?;
    let out = Command::new("ssh")
        .args(crate::ssh::ssh_opts(state, vm))
        .args(["-o", "BatchMode=yes"])
        .arg(format!("{user}@{ip}"))
        .arg(remote)
        .output()
        .context("failed to spawn ssh")?;
    if !out.status.success() {
        bail!(
            "ssh '{remote}' failed ({}) — is the SSH key installed? Run: vmcrate keyinstall {vm}",
            out.status
        );
    }
    if out.stdout.len() > 1024 * 1024 {
        bail!("guest output for '{remote}' exceeded the 1 MiB cap");
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

/// A filesystem-safe token for tmp paths derived from a VM name.
fn sanitize_vm(vm: &str) -> String {
    vm.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect()
}

/// Push a new hosts file: scp to a guest tmp path, then
/// `sudo sh -c 'cat tmp > /etc/hosts'` with the password filled by expect
/// (`-tt` so sudo can prompt on the pseudo-tty). The in-place `cat >` keeps
/// the original owner and permissions of /etc/hosts.
fn write_hosts(cfg: &Config, state: &State, vm: &str, content: &str) -> Result<()> {
    let ip = crate::api::vm_ip(cfg, vm).unwrap_or_default();
    if ip.is_empty() {
        bail!("VM '{vm}' is not running or has no IP");
    }
    let user = state.conf_value(vm, "SSH_USER", "")?;
    let tmp = format!("/tmp/vmcrate-hosts-{}", sanitize_vm(vm));
    let local = state.dir.join("tmp-hosts").join(sanitize_vm(vm));
    fs::create_dir_all(local.parent().unwrap())?;
    fs::write(&local, content)?;
    let dest = format!("{user}@{ip}:{tmp}");
    let status = Command::new("scp")
        .args(crate::ssh::ssh_opts(state, vm))
        .args(["-o", "BatchMode=yes"])
        .arg(&local)
        .arg(&dest)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .context("failed to spawn scp")?;
    if !status.success() {
        bail!(
            "hosts upload to '{vm}' failed — is the SSH key installed? Run: vmcrate keyinstall {vm}"
        );
    }
    let hosts = crate::platform::GuestOs::Macos.guest_hosts_path();
    let remote = format!("sudo sh -c 'cat {tmp} > {hosts} && rm -f {tmp}'");
    crate::ssh::run_expect_ssh_ex(cfg, state, vm, "-tt", &remote)
        .with_context(|| format!("cannot update /etc/hosts in '{vm}' (needs sudo)"))?;
    let _ = fs::remove_file(&local);
    Ok(())
}

/// Sync one guest: rebuild its managed hosts block from the current peer IPs.
/// Returns true when the file changed.
pub fn sync_vm(cfg: &Config, state: &State, vm_full: &str, peers: &[Peer]) -> Result<bool> {
    let existing = ssh_read(cfg, state, vm_full, "cat /etc/hosts")?;
    let updated = replace_block(&existing, &block_for(peers));
    if updated == existing {
        return Ok(false);
    }
    write_hosts(cfg, state, vm_full, &updated)?;
    Ok(true)
}

/// Sync every linked guest. Down VMs are skipped with a warn (sync again
/// after they come up). Returns (synced, skipped).
pub fn sync_all(
    cfg: &Config,
    state: &State,
    map: &BTreeMap<String, Vec<Peer>>,
) -> Result<(usize, usize)> {
    if map.values().any(|peers| !peers.is_empty()) {
        for (vm, peers) in map {
            if !peers.is_empty() {
                crate::api::require_vm_peer_network(cfg, vm)?;
                for peer in peers {
                    crate::api::require_vm_peer_network(cfg, &peer.full)?;
                }
            }
        }
    }
    let mut synced = 0;
    let mut skipped = 0;
    for (vm, peers) in map {
        if !crate::api::vm_running(cfg, vm) {
            ui::warn(format!("net: '{vm}' is not running — skipped"));
            skipped += 1;
            continue;
        }
        match sync_vm(cfg, state, vm, peers) {
            Ok(true) => {
                ui::info(format!("net: hosts block updated in '{vm}'"));
                synced += 1;
            }
            Ok(false) => ui::info(format!("net: hosts block in '{vm}' is up to date")),
            Err(e) => {
                ui::warn(format!("net: cannot sync '{vm}': {e:#}"));
                skipped += 1;
            }
        }
    }
    Ok((synced, skipped))
}

/// The peer table: VM, IP, peers, hosts-sync state.
pub fn status(cfg: &Config, state: &State, map: &BTreeMap<String, Vec<Peer>>) -> Result<i32> {
    println!("VM  IP  PEERS  HOSTS");
    for (vm, peers) in map {
        let ip = crate::api::vm_ip(cfg, vm).unwrap_or_default();
        let peer_names: Vec<String> = peers.iter().map(|p| p.full.clone()).collect();
        let hosts = if peers.iter().all(|p| !p.ip.is_empty()) && crate::api::vm_running(cfg, vm) {
            match ssh_read(cfg, state, vm, "cat /etc/hosts") {
                Ok(content) if content.contains(BEGIN) => "synced",
                Ok(_) => "stale",
                Err(_) => "unreadable",
            }
        } else {
            "down"
        };
        let ip_col = if ip.is_empty() { "-".to_string() } else { ip };
        println!("{vm}  {ip_col}  {}  {hosts}", peer_names.join(","));
    }
    Ok(0)
}

/// Host-side storage of pair keys: $STATE_DIR/pair-keys/<a>__<b>.
fn pair_key_path(state: &State, a: &str, b: &str) -> PathBuf {
    let (x, y) = if a <= b { (a, b) } else { (b, a) };
    state.dir.join("pair-keys").join(format!("{x}__{y}"))
}

/// Generate (or reuse) an ed25519 keypair on the host for a→b trust.
fn ensure_keypair(state: &State, a: &str, b: &str) -> Result<PathBuf> {
    let path = pair_key_path(state, a, b);
    if path.is_file() {
        return Ok(path);
    }
    fs::create_dir_all(path.parent().unwrap())?;
    let out = Command::new("ssh-keygen")
        .args(["-t", "ed25519", "-N", "", "-C"])
        .arg(format!("vmcrate-pair {a}->{b}"))
        .arg("-f")
        .arg(&path)
        .output()
        .context("failed to run ssh-keygen")?;
    if !out.status.success() {
        bail!(
            "ssh-keygen failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(path)
}

/// Try BatchMode ssh first (the key is installed), fall back to the expect
/// password fill — neither puts the password into argv.
fn ssh_batch_or_expect(cfg: &Config, state: &State, vm: &str, remote: &str) -> Result<()> {
    let ip = crate::api::vm_ip(cfg, vm).unwrap_or_default();
    if ip.is_empty() {
        bail!("VM '{vm}' is not running or has no IP");
    }
    let user = state.conf_value(vm, "SSH_USER", "")?;
    let batch = Command::new("ssh")
        .args(crate::ssh::ssh_opts(state, vm))
        .args(["-o", "BatchMode=yes"])
        .arg(format!("{user}@{ip}"))
        .arg(remote)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .context("failed to spawn ssh")?;
    if batch.success() {
        return Ok(());
    }
    crate::ssh::run_expect_ssh(cfg, state, vm, remote)
}

/// Pair two guests: a keypair is generated on the host, the public half is
/// authorized on `b`, and the private half stays on the host unless
/// `push_key` explicitly copies it into `a` (an informed, warned-about risk).
pub fn pair(cfg: &Config, state: &State, a: &str, b: &str, push_key: bool) -> Result<()> {
    crate::api::require_vm_peer_network(cfg, a)?;
    crate::api::require_vm_peer_network(cfg, b)?;
    if a == b {
        bail!("pairing a VM with itself makes no sense");
    }
    for vm in [a, b] {
        if !crate::api::vm_running(cfg, vm) {
            bail!("VM '{vm}' is not running — pair after compose up");
        }
    }
    let key = ensure_keypair(state, a, b)?;
    let pub_key = fs::read_to_string(key.with_extension("pub"))?
        .trim_end()
        .to_string();
    let tag = format!("vmcrate-pair={a}");
    let remote = format!(
        "mkdir -p ~/.ssh && chmod 700 ~/.ssh && touch ~/.ssh/authorized_keys && \
         chmod 600 ~/.ssh/authorized_keys && \
         (grep -qF '{tag}' ~/.ssh/authorized_keys || echo '{pub_key} {tag}' >> ~/.ssh/authorized_keys)"
    );
    ssh_batch_or_expect(cfg, state, b, &remote)?;
    if push_key {
        let secret_name = format!("pair-{b}");
        let private = fs::read(&key)?;
        crate::secrets::store_bytes(state, a, &secret_name, &private)?;
        crate::secrets::push(cfg, state, a, Some(&secret_name))?;
        ui::warn(format!(
            "the private pair key was pushed into '{a}' (~/vmcrate-secrets/{secret_name}) — guest access to '{a}' grants access to '{b}'"
        ));
    }
    crate::logging::audit("net_paired", a, &format!("-> {b} (push_key={push_key})"));
    ui::info(format!("paired: {a} -> {b} (public key authorized on {b})"));
    Ok(())
}

/// Remove the pairing: the authorized line leaves `b`, the host keypair and
/// any pushed copy in `a` are deleted.
pub fn unpair(cfg: &Config, state: &State, a: &str, b: &str) -> Result<()> {
    let tag = format!("vmcrate-pair={a}");
    if crate::api::vm_running(cfg, b) {
        // grep -v may legitimately produce an empty file — allow its exit code
        let remote = format!(
            "touch ~/.ssh/authorized_keys && \
             (grep -v '{tag}' ~/.ssh/authorized_keys > ~/.ssh/authorized_keys.tmp || true) && \
             mv ~/.ssh/authorized_keys.tmp ~/.ssh/authorized_keys && \
             chmod 600 ~/.ssh/authorized_keys"
        );
        ssh_batch_or_expect(cfg, state, b, &remote)?;
    }
    let key = pair_key_path(state, a, b);
    let _ = fs::remove_file(&key);
    let _ = fs::remove_file(key.with_extension("pub"));
    let secret_name = format!("pair-{b}");
    if crate::secrets::remove(state, a, &secret_name)? {
        let _ = crate::secrets::remove_in_guest(cfg, state, a, &secret_name);
    }
    crate::logging::audit("net_unpaired", a, &format!("-> {b}"));
    ui::info(format!("unpaired: {a} -> {b}"));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use std::collections::BTreeMap;

    #[test]
    fn block_lists_only_up_peers_with_two_aliases() {
        let peers = vec![
            Peer {
                full: "myproj-mac".into(),
                short: "mac".into(),
                ip: "192.168.64.5".into(),
            },
            Peer {
                full: "myproj-lin".into(),
                short: "lin".into(),
                ip: String::new(), // down
            },
        ];
        let block = block_for(&peers);
        assert!(block.contains(BEGIN), "{block}");
        assert!(
            block.contains("192.168.64.5 myproj-mac.vmcrate.local mac.vmcrate.local"),
            "{block}"
        );
        assert!(
            !block.contains("myproj-lin"),
            "down peers stay out: {block}"
        );
        assert!(block.contains(END), "{block}");
    }

    #[test]
    fn replace_block_is_idempotent_and_keeps_foreign_lines() {
        let existing = "127.0.0.1 localhost\n";
        let once = replace_block(existing, &block_for(&[]));
        assert!(once.contains("127.0.0.1 localhost"));
        assert!(once.contains(BEGIN) && once.contains(END));
        // a second sync produces the same file — no marker growth
        assert_eq!(replace_block(&once, &block_for(&[])), once);
        // an old block is fully replaced, not duplicated
        let with_peer = replace_block(
            &once,
            &block_for(&[Peer {
                full: "x".into(),
                short: "x".into(),
                ip: "1.2.3.4".into(),
            }]),
        );
        assert!(with_peer.contains("1.2.3.4 x.vmcrate.local"));
        assert_eq!(with_peer.matches(BEGIN).count(), 1);
    }

    #[test]
    fn links_map_is_symmetric_with_compose_names() {
        let base = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
        let dir = crate::testutil::TempDir::new(
            &std::path::Path::new(&base).join("Dev"),
            "vmcrate-net-links",
        );
        let compose_file = dir.join("compose.yaml");
        fs::write(
            &compose_file,
            "settings:\n  prefix: p-\nvm:\n  - name: a\n    links: [b]\n  - name: b\n",
        )
        .unwrap();
        let mut warnings = Vec::new();
        let compose = Compose::load(
            &compose_file,
            &crate::envfile::EnvSource::default(),
            &mut warnings,
        )
        .unwrap();
        let cfg = Config {
            tart_bin: "tart".into(),
            vetu_bin: "vetu".into(),
            micro_bin: "vmicro".into(),
            hyperv_powershell: String::new(),
            hyperv_vmconnect: String::new(),
            backend: crate::backends::BackendKind::default(),
            locale: crate::i18n::Locale::default(),
            vm_name_prefix: "sandbox-".into(),
            image_macos: String::new(),
            image_linux: String::new(),
            default_os: "macos".into(),
            default_ssh_user: String::new(),
            default_ssh_password: String::new(),
            default_cpu: "4".into(),
            default_memory_mb: "4096".into(),
            default_disk_gb: "60".into(),
            allowed_mount_roots_raw: String::new(),
            allowed_mount_roots: vec![],
            ip_wait_seconds: 180,
            secret_patterns: vec![],
            secret_policy: crate::config::SecretPolicy::Deny,
            secret_scan_depth: 4,
            ssh_config_sync: false,
            state_dir: dir.path().to_path_buf(),
            oauth_raw: BTreeMap::new(),
        };
        let state = State::new(dir.path());
        let map = links_map(&compose, &cfg, &state);
        assert_eq!(map.len(), 2, "both directions: {map:?}");
        let a_peers = &map["p-a"];
        assert_eq!(a_peers[0].full, "p-b");
        assert_eq!(a_peers[0].short, "b");
        let b_peers = &map["p-b"];
        assert_eq!(b_peers[0].full, "p-a");
        assert_eq!(b_peers[0].short, "a");
        assert!(b_peers[0].ip.is_empty(), "no conf yet — no IP");
    }
}

#[cfg(test)]
mod path_tests {
    use super::*;

    #[test]
    fn sanitize_vm_is_filesystem_safe() {
        assert_eq!(sanitize_vm("sandbox-a"), "sandbox-a");
        assert_eq!(sanitize_vm("my proj/x:y"), "my-proj-x-y");
    }

    #[test]
    fn pair_key_path_is_canonical_regardless_of_argument_order() {
        let base = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
        let dir = crate::testutil::TempDir::new(
            &std::path::Path::new(&base).join("Dev"),
            "vmcrate-net-pair",
        );
        let state = State::new(dir.path());
        let ab = pair_key_path(&state, "sandbox-a", "sandbox-b");
        let reverse_key = pair_key_path(&state, "sandbox-b", "sandbox-a");
        assert_eq!(ab, reverse_key, "one pair — one key file");
        assert!(ab.to_string_lossy().contains("sandbox-a__sandbox-b"));
    }
}

#[cfg(test)]
mod guard_tests {
    use super::*;

    #[test]
    fn replace_block_treats_unbalanced_markers_as_foreign_lines() {
        // END before BEGIN — the pair is not a managed block, nothing between
        // them may be deleted; the stray markers stay as foreign lines and the
        // fresh block is appended after them
        let existing = "# END vmcrate-managed (guest hosts)\n127.0.0.1 localhost\n# BEGIN vmcrate-managed (guest hosts)\n";
        let out = replace_block(existing, &block_for(&[]));
        assert_eq!(out.matches("127.0.0.1 localhost").count(), 1, "{out}");
        assert_eq!(out.matches(BEGIN).count(), 2, "{out}");
        assert_eq!(out.matches(END).count(), 2, "{out}");

        // a lone BEGIN without END must survive as a foreign line too
        let existing = "127.0.0.1 localhost\n# BEGIN vmcrate-managed (guest hosts)\n";
        let out = replace_block(existing, &block_for(&[]));
        assert!(out.contains("127.0.0.1 localhost"), "{out}");
        assert_eq!(out.matches(BEGIN).count(), 2, "{out}");
    }

    #[test]
    fn mutually_declared_links_deduplicate_to_one_peer_each() {
        let base = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
        let dir = crate::testutil::TempDir::new(
            &std::path::Path::new(&base).join("Dev"),
            "vmcrate-net-dedup",
        );
        let compose_file = dir.join("vmcrate-compose.yaml");
        fs::write(
            &compose_file,
            "vm:\n  - name: a\n    links: [b]\n  - name: b\n    links: [a]\n",
        )
        .unwrap();
        let mut warnings = Vec::new();
        let compose = Compose::load(
            &compose_file,
            &crate::envfile::EnvSource::default(),
            &mut warnings,
        )
        .unwrap();
        let cfg = Config {
            tart_bin: "tart".into(),
            vetu_bin: "vetu".into(),
            micro_bin: "vmicro".into(),
            hyperv_powershell: String::new(),
            hyperv_vmconnect: String::new(),
            backend: crate::backends::BackendKind::default(),
            locale: crate::i18n::Locale::default(),
            vm_name_prefix: "sandbox-".into(),
            image_macos: String::new(),
            image_linux: String::new(),
            default_os: "macos".into(),
            default_ssh_user: String::new(),
            default_ssh_password: String::new(),
            default_cpu: "4".into(),
            default_memory_mb: "4096".into(),
            default_disk_gb: "60".into(),
            allowed_mount_roots_raw: String::new(),
            allowed_mount_roots: vec![],
            ip_wait_seconds: 180,
            secret_patterns: vec![],
            secret_policy: crate::config::SecretPolicy::Deny,
            secret_scan_depth: 4,
            ssh_config_sync: false,
            state_dir: dir.path().to_path_buf(),
            oauth_raw: BTreeMap::new(),
        };
        let state = State::new(dir.path());
        let map = links_map(&compose, &cfg, &state);
        // a↔b declared in both directions — each side keeps exactly one peer
        assert_eq!(map["sandbox-a"].len(), 1, "{map:?}");
        assert_eq!(map["sandbox-b"].len(), 1, "{map:?}");
    }
}
