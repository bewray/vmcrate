// Broker integration tests depend on Unix file modes and Unix socket behavior.
//! Guest broker and bridge protocol integration tests.
#![cfg(unix)]

#[path = "../src/guest_transport.rs"]
mod guest_transport;
// The source module is compiled directly here; its structured-event hook is a
// no-op because this crate has no operator-plane logging.
mod logging {
    pub fn event(_kind: &str, _subject: &str, _fields: &[(&str, &str)]) {}
}

// The source module is compiled directly here; its hardened atomic writer is
// provided by the library crate in the real build.
mod fsx {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::Path;

    pub fn write_bytes_atomic(path: &Path, content: &[u8], mode: u32) -> anyhow::Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(mode)
            .open(path)?;
        file.write_all(content)?;
        file.sync_all()?;
        Ok(())
    }
}

// The source module is compiled directly here; its redaction registry is the
// library crate's real one in the actual build. This stub keeps the same
// contract (registered values are masked) so the secret_provider tests assert
// the true invariant in both contexts.
mod secrets {
    use std::borrow::Cow;
    use std::collections::BTreeSet;
    use std::sync::Mutex;

    static REGISTRY: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

    pub fn register(value: &str) {
        if value.is_empty() {
            return;
        }
        if let Ok(mut set) = REGISTRY.lock() {
            set.insert(value.to_string());
        }
    }

    pub fn redact(text: &str) -> Cow<'_, str> {
        let Ok(set) = REGISTRY.lock() else {
            return Cow::Borrowed(text);
        };
        let mut values: Vec<&String> = set.iter().collect();
        values.sort_by_key(|value| std::cmp::Reverse(value.len()));
        let mut out: Option<String> = None;
        for value in values {
            let haystack = out.as_deref().unwrap_or(text);
            if haystack.contains(value.as_str()) {
                out = Some(haystack.replace(value.as_str(), "***"));
            }
        }
        match out {
            Some(s) => Cow::Owned(s),
            None => Cow::Borrowed(text),
        }
    }
}

#[path = "../src/network_policy.rs"]
mod network_policy;
#[path = "../src/os_entropy.rs"]
mod os_entropy;
#[path = "../src/sandbox_broker.rs"]
mod sandbox_broker;
#[path = "../src/secret_provider.rs"]
mod secret_provider;

use sandbox_broker::{
    ProviderConfig, ProviderKind, ProviderStore, WireMessage, decode_frame, encode_frame,
    forward_responses, normalize_responses_body, provider_origin,
};

#[test]
fn wire_frames_roundtrip_and_reject_unknown_or_duplicate_fields() {
    let msg = WireMessage::ProviderRequest {
        v: 1,
        request_id: "req_1".into(),
        route: "/v1/responses".into(),
        body_len: 12,
        stream: true,
    };
    assert_eq!(decode_frame(&encode_frame(&msg).unwrap()).unwrap(), msg);
    let duplicate = br#"{"type":"provider_request","v":1,"v":1,"request_id":"r","route":"/v1/responses","body_len":1,"stream":true}"#;
    let mut frame = (duplicate.len() as u32).to_be_bytes().to_vec();
    frame.extend_from_slice(duplicate);
    assert!(decode_frame(&frame).is_err());
    let unknown = br#"{"type":"provider_request","v":1,"request_id":"r","route":"/v1/responses","body_len":1,"stream":true,"url":"http://evil"}"#;
    let mut frame = (unknown.len() as u32).to_be_bytes().to_vec();
    frame.extend_from_slice(unknown);
    assert!(decode_frame(&frame).is_err());
}

#[test]
fn frame_sizes_routes_and_chunks_are_bounded() {
    let mut frame = 0x0010_0001u32.to_be_bytes().to_vec();
    frame.resize(4 + 0x0010_0001, b' ');
    assert!(decode_frame(&frame).is_err());
    let bad_route = WireMessage::ProviderRequest {
        v: 1,
        request_id: "r".into(),
        route: "/v1/chat/completions".into(),
        body_len: 1,
        stream: true,
    };
    assert!(encode_frame(&bad_route).is_err());
    let bad_chunk = WireMessage::Data {
        v: 1,
        stream_id: "s".into(),
        seq: 0,
        data_b64: "!!!!".into(),
    };
    assert!(encode_frame(&bad_chunk).is_err());

    let guest_selected_grant = WireMessage::ConnectOpen {
        v: 1,
        stream_id: "stream_1".into(),
        grant_id: "host-grant".into(),
        hostname: "example.com".into(),
        port: 443,
    };
    assert!(encode_frame(&guest_selected_grant).is_err());
}

#[test]
fn provider_keys_are_host_only_and_summaries_never_return_them() {
    let dir = std::env::temp_dir().join(format!("vmcrate-provider-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let store = ProviderStore::new(&dir).unwrap();
    store
        .configure(
            "unit",
            ProviderConfig {
                kind: ProviderKind::OpenAi,
                model: "test-model".into(),
                max_output_tokens: 256,
            },
            b"sk-test-key-1234567890",
        )
        .unwrap();
    let entry = store.inspect("unit").unwrap();
    assert!(entry.credential_present);
    let rendered = serde_json::to_string(&entry).unwrap();
    assert!(!rendered.contains("sk-test-key"));
    assert!(
        store
            .configure(
                "../x",
                ProviderConfig {
                    kind: ProviderKind::OpenAi,
                    model: "test-model".into(),
                    max_output_tokens: 256
                },
                b"sk-test-key-1234567890"
            )
            .is_err()
    );
    assert!(
        store
            .configure(
                "unit",
                ProviderConfig {
                    kind: ProviderKind::OpenAi,
                    model: "test-model".into(),
                    max_output_tokens: 256
                },
                b"bad\nsecret-value"
            )
            .is_err()
    );
    store.remove("unit").unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn local_responses_provider_never_accepts_or_stores_a_key() {
    let dir = std::env::temp_dir().join(format!(
        "vmcrate-provider-local-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let store = ProviderStore::new(&dir).unwrap();
    let cfg = ProviderConfig {
        kind: ProviderKind::LocalResponses { port: 39091 },
        model: "local-model".into(),
        max_output_tokens: 128,
    };
    store.configure("local", cfg, b"").unwrap();
    assert!(!store.inspect("local").unwrap().credential_present);
    assert!(
        store
            .configure(
                "local",
                ProviderConfig {
                    kind: ProviderKind::LocalResponses { port: 39091 },
                    model: "local-model".into(),
                    max_output_tokens: 128
                },
                b"unexpected-secret-value"
            )
            .is_err()
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn responses_request_is_reconstructed_with_host_model_and_budget() {
    let config = ProviderConfig {
        kind: ProviderKind::LocalResponses { port: 39091 },
        model: "bound-model".into(),
        max_output_tokens: 512,
    };
    let normalized = normalize_responses_body(
        br#"{"model":"guest-chosen","stream":false,"max_output_tokens":9999,"input":"hello"}"#,
        &config,
    )
    .unwrap();
    let value: serde_json::Value = serde_json::from_slice(&normalized).unwrap();
    assert_eq!(value["model"], "bound-model");
    assert_eq!(value["stream"], true);
    assert_eq!(value["max_output_tokens"], 512);
    assert!(
        normalize_responses_body(br#"{"model":"x","model":"y","input":"ignore me"}"#, &config)
            .is_err()
    );
    assert!(normalize_responses_body(br#"[]"#, &config).is_err());
    assert_eq!(
        provider_origin(ProviderKind::OpenAi),
        "https://api.openai.com"
    );
    assert_eq!(
        provider_origin(ProviderKind::LocalResponses { port: 39091 }),
        "http://127.0.0.1:39091"
    );
}

#[test]
fn local_responses_fixture_streams_sse_without_provider_credentials() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::os::unix::fs::PermissionsExt;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let fixture = std::thread::spawn(move || {
        let (mut client, _) = listener.accept().unwrap();
        let mut request = Vec::new();
        let mut buffer = [0u8; 4096];
        let header_end = loop {
            let n = client.read(&mut buffer).unwrap();
            assert!(n > 0);
            request.extend_from_slice(&buffer[..n]);
            if let Some(index) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                break index + 4;
            }
        };
        let headers = String::from_utf8_lossy(&request[..header_end]).to_ascii_lowercase();
        assert!(headers.contains("post /v1/responses http/1.1"));
        assert!(!headers.contains("authorization:"));
        let length = headers
            .lines()
            .find_map(|line| {
                line.strip_prefix("content-length:")
                    .and_then(|v| v.trim().parse::<usize>().ok())
            })
            .unwrap();
        while request.len() < header_end + length {
            let n = client.read(&mut buffer).unwrap();
            assert!(n > 0);
            request.extend_from_slice(&buffer[..n]);
        }
        let body: serde_json::Value =
            serde_json::from_slice(&request[header_end..header_end + length]).unwrap();
        assert_eq!(body["model"], "fixture-bound-model");
        assert_eq!(body["stream"], true);
        assert_eq!(body["max_output_tokens"], 64);
        let sse = b"event: response.created\ndata: {\"type\":\"response.created\"}\n\nevent: response.completed\ndata: {\"type\":\"response.completed\"}\n\n";
        write!(client, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", sse.len()).unwrap();
        client.write_all(sse).unwrap();
    });
    let state = std::env::temp_dir().join(format!("vmcrate-broker-fixture-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&state);
    std::fs::create_dir(&state).unwrap();
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
    let config = ProviderConfig {
        kind: ProviderKind::LocalResponses { port },
        model: "fixture-bound-model".into(),
        max_output_tokens: 64,
    };
    let mut output = Vec::new();
    forward_responses(&state, &config, b"", br#"{"model":"guest-choice","input":"local fixture","stream":false,"max_output_tokens":999}"#, |event| { output.extend_from_slice(event); Ok(()) }).unwrap();
    fixture.join().unwrap();
    assert!(
        String::from_utf8(output)
            .unwrap()
            .contains("response.completed")
    );
    assert!(
        !state
            .join("broker/request-bodies")
            .join("nonexistent")
            .exists()
    );
    let _ = std::fs::remove_dir_all(state);
}

#[test]
fn provider_error_sse_is_replaced_with_generic_message() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::os::unix::fs::PermissionsExt;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let fixture = std::thread::spawn(move || {
        let (mut client, _) = listener.accept().unwrap();
        let mut request = [0u8; 8192];
        let _ = client.read(&mut request).unwrap();
        let sse = b"event: error\ndata: {\"type\":\"error\",\"message\":\"sensitive upstream detail\"}\n\n";
        write!(client, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", sse.len()).unwrap();
        client.write_all(sse).unwrap();
    });
    let state = std::env::temp_dir().join(format!("vmcrate-broker-error-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&state);
    std::fs::create_dir(&state).unwrap();
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
    let config = ProviderConfig {
        kind: ProviderKind::LocalResponses { port },
        model: "local".into(),
        max_output_tokens: 64,
    };
    let mut output = Vec::new();
    forward_responses(&state, &config, b"", br#"{"input":"hello"}"#, |event| {
        output.extend_from_slice(event);
        Ok(())
    })
    .unwrap();
    fixture.join().unwrap();
    let output = String::from_utf8(output).unwrap();
    assert!(output.contains("provider request failed"));
    assert!(!output.contains("sensitive upstream detail"));
    let _ = std::fs::remove_dir_all(state);
}

#[test]
fn python_loopback_bridge_forwards_http_through_host_responses_fixture() {
    use std::io::{BufReader, Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::os::unix::fs::PermissionsExt;
    use std::process::{Child, Command, Stdio};

    struct ChildGuard(Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    fn recv_frame(reader: &mut impl Read) -> WireMessage {
        let mut header = [0u8; 4];
        reader.read_exact(&mut header).unwrap();
        let size = u32::from_be_bytes(header) as usize;
        assert!(size > 0 && size <= sandbox_broker::MAX_FRAME_BYTES);
        let mut bytes = Vec::with_capacity(size + 4);
        bytes.extend_from_slice(&header);
        bytes.resize(size + 4, 0);
        reader.read_exact(&mut bytes[4..]).unwrap();
        decode_frame(&bytes).unwrap()
    }
    fn send_frame(writer: &mut impl Write, frame: &WireMessage) {
        writer.write_all(&encode_frame(frame).unwrap()).unwrap();
        writer.flush().unwrap();
    }

    let fixture_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let fixture_port = fixture_listener.local_addr().unwrap().port();
    let fixture = std::thread::spawn(move || {
        let (mut client, _) = fixture_listener.accept().unwrap();
        let mut request = Vec::new();
        let mut buf = [0u8; 4096];
        let header_end = loop {
            let n = client.read(&mut buf).unwrap();
            assert!(n > 0);
            request.extend_from_slice(&buf[..n]);
            if let Some(i) = request.windows(4).position(|x| x == b"\r\n\r\n") {
                break i + 4;
            }
        };
        let headers = String::from_utf8_lossy(&request[..header_end]).to_ascii_lowercase();
        let len = headers
            .lines()
            .find_map(|line| {
                line.strip_prefix("content-length:")
                    .and_then(|v| v.trim().parse::<usize>().ok())
            })
            .unwrap();
        while request.len() < header_end + len {
            let n = client.read(&mut buf).unwrap();
            assert!(n > 0);
            request.extend_from_slice(&buf[..n]);
        }
        let body: serde_json::Value =
            serde_json::from_slice(&request[header_end..header_end + len]).unwrap();
        assert_eq!(body["model"], "loopback-bound");
        let sse = b"event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"hello from fixture\"}\n\nevent: response.completed\ndata: {\"type\":\"response.completed\"}\n\n";
        write!(client, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", sse.len()).unwrap();
        client.write_all(sse).unwrap();
    });

    let guest_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let guest_port = guest_listener.local_addr().unwrap().port();
    drop(guest_listener);
    let bridge_path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("guest/agent-linux-arm64/bridge.py");
    let child = Command::new("python3")
        .arg(&bridge_path)
        .args([
            "--port",
            &guest_port.to_string(),
            "--model",
            "loopback-bound",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut child = ChildGuard(child);
    let mut host_in = child.0.stdin.take().unwrap();
    let mut host_out = BufReader::new(child.0.stdout.take().unwrap());
    assert!(matches!(
        recv_frame(&mut host_out),
        WireMessage::Hello {
            bridge_version: 1,
            ..
        }
    ));

    let http = std::thread::spawn(move || {
        let mut client = TcpStream::connect(("127.0.0.1", guest_port)).unwrap();
        let body = br#"{"model":"guest-model","stream":true,"input":"please respond"}"#;
        write!(client, "POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer dummy-only\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).unwrap();
        client.write_all(body).unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).unwrap();
        response
    });
    let first = recv_frame(&mut host_out);
    let (request_id, body_len) = match first {
        WireMessage::ProviderRequest {
            request_id,
            route,
            body_len,
            stream: true,
            ..
        } => {
            assert_eq!(route, "/v1/responses");
            (request_id, body_len)
        }
        other => panic!("unexpected frame: {other:?}"),
    };
    let mut request_body = Vec::with_capacity(body_len);
    let mut expected_seq = 0;
    while request_body.len() < body_len {
        match recv_frame(&mut host_out) {
            WireMessage::ProviderBody {
                request_id: id,
                seq,
                data_b64,
                ..
            } => {
                assert_eq!(id, request_id);
                assert_eq!(seq, expected_seq);
                use base64::Engine;
                request_body.extend_from_slice(
                    &base64::engine::general_purpose::STANDARD
                        .decode(data_b64)
                        .unwrap(),
                );
                expected_seq += 1;
            }
            other => panic!("unexpected body frame: {other:?}"),
        }
    }
    let state = std::env::temp_dir().join(format!("vmcrate-bridge-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&state);
    std::fs::create_dir(&state).unwrap();
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
    let cfg = ProviderConfig {
        kind: ProviderKind::LocalResponses { port: fixture_port },
        model: "loopback-bound".into(),
        max_output_tokens: 128,
    };
    let mut seq = 0u32;
    let mut response_started = false;
    forward_responses(&state, &cfg, b"", &request_body, |event| {
        use base64::Engine;
        if !response_started {
            send_frame(
                &mut host_in,
                &WireMessage::ProviderResponse {
                    v: 1,
                    request_id: request_id.clone(),
                    status: 200,
                    body_len: 0,
                    stream: true,
                },
            );
            response_started = true;
        }
        for chunk in event.chunks(sandbox_broker::MAX_CHUNK_BYTES) {
            send_frame(
                &mut host_in,
                &WireMessage::ProviderData {
                    v: 1,
                    request_id: request_id.clone(),
                    seq,
                    data_b64: base64::engine::general_purpose::STANDARD.encode(chunk),
                },
            );
            seq += 1;
        }
        Ok(())
    })
    .unwrap();
    send_frame(&mut host_in, &WireMessage::ProviderEnd { v: 1, request_id });
    fixture.join().unwrap();
    let response = String::from_utf8(http.join().unwrap()).unwrap();
    assert!(response.starts_with("HTTP/1.1 200"));
    assert!(response.contains("text/event-stream"));
    assert!(response.contains("hello from fixture"));
    assert!(response.contains("response.completed"));
    drop(host_in);
    let _ = child.0.kill();
    let _ = child.0.wait();
    let _ = std::fs::remove_dir_all(state);
}
