//! Unix socket bridge tests for delegated guest streams.
#![cfg(unix)]

#[path = "../src/delegation_bridge.rs"]
mod delegation_bridge;
#[path = "../src/guest_transport.rs"]
mod guest_transport;

use delegation_bridge::{BridgeConfig, start_guest_bridge};
use guest_transport::{GuestStreamFactory, StreamLimits, TartAgentStdio};
use std::ffi::OsString;
use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

struct FakeFactory(TartAgentStdio);
impl GuestStreamFactory for FakeFactory {
    fn spawn_stream(
        &self,
        argv: &[OsString],
        limits: StreamLimits,
    ) -> anyhow::Result<guest_transport::GuestExecStream> {
        self.0.spawn_stream(argv, limits)
    }
}

fn factory() -> Arc<dyn GuestStreamFactory> {
    let root = std::env::temp_dir().join(format!("vmcrate-delegation-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    let script = root.join("fake-transport");
    std::fs::write(&script, "#!/bin/sh\ncat\n").unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
    Arc::new(FakeFactory(TartAgentStdio::new(script, "fake").unwrap()))
}

fn bridge(path: PathBuf, timeout: Duration) -> delegation_bridge::BridgeHandle {
    let mut cfg = BridgeConfig::new("micro-1", vec![OsString::from("ignored")], path);
    cfg.idle_timeout = timeout;
    start_guest_bridge(factory(), cfg).unwrap()
}

fn socket_path(label: &str) -> PathBuf {
    std::env::temp_dir().join(format!("vmcrate-{label}-{}.sock", std::process::id()))
}

#[test]
fn full_duplex_echo_dials_micro_peer_and_counts_both_directions() {
    let path = socket_path("delegation-full");
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    let banner = b"micro-ready";
    let peer = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream.write_all(banner).unwrap();
        let mut buf = [0; 2048];
        while let Ok(n) = stream.read(&mut buf) {
            if n == 0 {
                break;
            }
            stream.write_all(&buf[..n]).unwrap();
        }
    });
    let bridge = Arc::new(bridge(path.clone(), Duration::from_secs(3)));
    let (mut local, bridge_side) = UnixStream::pair().unwrap();
    let bridge_for_handler = bridge.clone();
    let handler = std::thread::spawn(move || bridge_for_handler.handle_local_conn(bridge_side));
    let mut received_banner = vec![0; banner.len()];
    local.read_exact(&mut received_banner).unwrap();
    assert_eq!(received_banner, banner);
    let bytes: Vec<u8> = (0..=255).cycle().take(4096).collect();
    local.write_all(&bytes).unwrap();
    local.shutdown(std::net::Shutdown::Write).unwrap();
    let mut echoed = Vec::new();
    local.read_to_end(&mut echoed).unwrap();
    assert_eq!(echoed, bytes);
    handler.join().unwrap().unwrap();
    peer.join().unwrap();
    assert_eq!(bridge.stats().opened, 1);
    assert_eq!(bridge.stats().closed, 1);
    assert_eq!(
        bridge.stats().bytes,
        (bytes.len() * 2 + banner.len()) as u64
    );
    let _ = std::fs::remove_file(path);
}

#[test]
fn idle_timeout_closes_connection_within_bound() {
    let path = socket_path("delegation-idle");
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    let peer = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0; 1];
        let _ = stream.read(&mut buf);
    });
    let bridge = bridge(path.clone(), Duration::from_millis(250));
    let (mut local, bridge_side) = UnixStream::pair().unwrap();
    let started = Instant::now();
    let handler = std::thread::spawn(move || bridge.handle_local_conn(bridge_side));
    let mut byte = [0; 1];
    let _ = local.read(&mut byte);
    assert!(started.elapsed() < Duration::from_secs(2));
    assert!(handler.join().unwrap().is_err());
    peer.join().unwrap();
    let _ = std::fs::remove_file(path);
}

#[test]
fn guest_side_close_tears_down_micro_peer_and_updates_stats() {
    let path = socket_path("delegation-close");
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    let peer = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0; 1024];
        loop {
            if stream.read(&mut buf).unwrap() == 0 {
                break;
            }
        }
        stream.shutdown(std::net::Shutdown::Write).unwrap();
    });
    let bridge = Arc::new(bridge(path.clone(), Duration::from_secs(1)));
    let (mut local, bridge_side) = UnixStream::pair().unwrap();
    let bridge_for_handler = bridge.clone();
    let handler = std::thread::spawn(move || bridge_for_handler.handle_local_conn(bridge_side));
    local.shutdown(std::net::Shutdown::Write).unwrap();
    let mut buf = [0; 1];
    assert_eq!(local.read(&mut buf).unwrap(), 0);
    let deadline = Instant::now() + Duration::from_secs(2);
    while !handler.is_finished() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(handler.is_finished(), "bridge did not finish within bound");
    assert!(
        handler.join().unwrap().is_ok(),
        "bridge must end cleanly after guest close"
    );
    peer.join().unwrap();
    assert_eq!(bridge.stats().opened, 1);
    assert_eq!(bridge.stats().closed, 1);
    assert_eq!(bridge.stats().bytes, 0);
    let _ = std::fs::remove_file(path);
}
