use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::{Duration, Instant};

#[path = "../src/guest_transport.rs"]
mod guest_transport;
use guest_transport::{ExecLimits, GuestStreamFactory, StreamLimits, TartGuestTransport};

fn temp_root() -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "vmcrate-guest-transport-{}-{}",
        std::process::id(),
        Instant::now().elapsed().as_nanos()
    ));
    fs::create_dir_all(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    path
}

fn fake_tart(root: &std::path::Path) -> PathBuf {
    let path = root.join("fake-tart");
    fs::write(&path, "#!/bin/sh\ncat\n").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    path
}

#[test]
fn exec_and_persistent_stream_preserve_binary_bytes() {
    let root = temp_root();
    let transport = TartGuestTransport::new(fake_tart(&root), "test-agent").unwrap();
    let binary: Vec<u8> = (0..=255).cycle().take(64 * 1024).collect();
    let output = transport
        .exec(
            &[OsString::from("ignored"), OsString::from("two words")],
            Some(&binary),
            ExecLimits {
                timeout: Duration::from_secs(5),
                max_stdin_bytes: 128 * 1024,
                max_stdout_bytes: 128 * 1024,
                max_stderr_bytes: 1024,
            },
        )
        .unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, binary);

    let mut stream = transport
        .spawn_stream(
            &[OsString::from("ignored")],
            StreamLimits {
                total_timeout: None,
                // The byte quota covers both directions; this round-trip
                // writes 64 KiB and reads the same 64 KiB back.
                max_total_bytes: 128 * 1024,
            },
        )
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    stream.write_all(&binary, deadline).unwrap();
    stream.close_stdin();
    let mut got = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match stream.read_some(&mut chunk, deadline) {
            Ok(0) => break,
            Ok(n) => got.extend_from_slice(&chunk[..n]),
            Err(error) => panic!("guest stream failed: {error}"),
        }
    }
    assert_eq!(got, binary);
    assert!(stream.wait(deadline).unwrap().success());
    fs::remove_dir_all(root).unwrap();
}
