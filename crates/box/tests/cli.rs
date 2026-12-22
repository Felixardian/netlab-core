//! CLI end-to-end (official cmd/sing-box): check/format/merge/
//! generate/rule-set/run with signals, through the real binary.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_sing-box")
}

fn tmpdir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("sbcli-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_cli(args: &[&str], cwd: &std::path::Path) -> (i32, String, String) {
    let out = Command::new(bin())
        .args(args)
        .current_dir(cwd)
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn check_format_merge_generate() {
    let dir = tmpdir("basic");
    std::fs::write(
        dir.join("a.json"),
        r#"{"log":{"level":"info"},"outbounds":[{"type":"direct","tag":"direct"}]}"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("b.json"),
        r#"{"log":{"level":"debug","timestamp":true},"outbounds":[{"type":"block","tag":"block"}]}"#,
    )
    .unwrap();
    let (code, _, _) = run_cli(&["check", "-c", "a.json"], &dir);
    assert_eq!(code, 0);
    let (code, _, err) = run_cli(&["check", "-c", "missing.json"], &dir);
    assert_eq!(code, 1, "{err}");
    std::fs::write(dir.join("bad.json"), r#"{"outbounds":[{"type":"nope"}]}"#).unwrap();
    let (code, _, _) = run_cli(&["check", "-c", "bad.json"], &dir);
    assert_eq!(code, 1);
    // merge: earlier scalar wins, arrays concatenate (badjson).
    let (code, _, err) = run_cli(
        &["merge", "merged.json", "-c", "a.json", "-c", "b.json"],
        &dir,
    );
    assert_eq!(code, 0, "{err}");
    let merged: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("merged.json")).unwrap()).unwrap();
    assert_eq!(merged["log"]["level"], "info");
    assert_eq!(merged["log"]["timestamp"], true);
    assert_eq!(merged["outbounds"][0]["tag"], "direct");
    assert_eq!(merged["outbounds"][1]["tag"], "block");
    let (code, _, _) = run_cli(&["check", "-c", "merged.json"], &dir);
    assert_eq!(code, 0);
    // format -w rewrites pretty.
    let (code, _, _) = run_cli(&["format", "-w", "-c", "a.json"], &dir);
    assert_eq!(code, 0);
    assert!(std::fs::read_to_string(dir.join("a.json"))
        .unwrap()
        .contains("\n  \"log\""));
    // format accepts JSON comments (check does) and drops
    // them; a semantically bad config is rejected, not
    // pretty-printed (official format unmarshals options).
    std::fs::write(
        dir.join("commented.json"),
        "{// local note\n\"outbounds\":[{\"type\":\"direct\",\"tag\":\"direct\"}]}",
    )
    .unwrap();
    let (code, out, err) = run_cli(&["format", "-c", "commented.json"], &dir);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("\"direct\""), "{out}");
    let (code, _, _) = run_cli(&["format", "-c", "bad.json"], &dir);
    assert_eq!(code, 1);
    // generate uuid v4 shape; wg keypair base64 44 chars.
    let (code, out, _) = run_cli(&["generate", "uuid"], &dir);
    assert_eq!(code, 0);
    let uuid = out.trim();
    assert_eq!(uuid.len(), 36);
    assert_eq!(&uuid[14..15], "4");
    let (code, out, _) = run_cli(&["generate", "wg-keypair"], &dir);
    assert_eq!(code, 0);
    for line in out.lines() {
        let value = line.split(": ").nth(1).unwrap();
        assert_eq!(value.len(), 44, "{line}");
    }
    let (code, out, _) = run_cli(&["generate", "rand", "16", "--hex"], &dir);
    assert_eq!(code, 0);
    assert_eq!(out.trim().len(), 32);
    let (code, _, err) = run_cli(&["api", "status"], &dir);
    assert_eq!(code, 1);
    assert!(err.contains("missing API service URL"), "{err}");
}

#[test]
fn rule_set_compile_match_decompile() {
    let dir = tmpdir("ruleset");
    std::fs::write(
        dir.join("rs.json"),
        r#"{"version":3,"rules":[{"domain_suffix":["example.com"]},{"ip_cidr":["10.0.0.0/8"]}]}"#,
    )
    .unwrap();
    let (code, _, err) = run_cli(&["rule-set", "compile", "rs.json", "-o", "rs.srs"], &dir);
    assert_eq!(code, 0, "{err}");
    assert!(dir.join("rs.srs").exists());
    let (code, out, _) = run_cli(
        &[
            "rule-set",
            "match",
            "rs.srs",
            "www.example.com",
            "-f",
            "binary",
        ],
        &dir,
    );
    assert_eq!((code, out.trim()), (0, "true"));
    let (code, out, _) = run_cli(&["rule-set", "match", "rs.json", "10.1.2.3"], &dir);
    assert_eq!((code, out.trim()), (0, "true"));
    let (code, out, _) = run_cli(&["rule-set", "match", "rs.json", "other.org"], &dir);
    assert_eq!((code, out.trim()), (0, "false"));
    let (code, _, err) = run_cli(
        &["rule-set", "decompile", "rs.srs", "-o", "back.json"],
        &dir,
    );
    assert_eq!(code, 0, "{err}");
    let back = std::fs::read_to_string(dir.join("back.json")).unwrap();
    assert!(back.contains("example.com"), "{back}");
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn wait_port(port: u16, child: &mut Child) {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return;
        }
        if let Some(status) = child.try_wait().unwrap() {
            panic!("sing-box exited early: {status}");
        }
        assert!(Instant::now() < deadline, "port {port} never opened");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[cfg(unix)]
#[test]
fn run_socks_and_signals() {
    let dir = tmpdir("run");
    // echo server
    let echo = TcpListener::bind("127.0.0.1:0").unwrap();
    let echo_port = echo.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut s in echo.incoming().map_while(Result::ok) {
            std::thread::spawn(move || {
                let mut buf = [0u8; 1024];
                if let Ok(n) = s.read(&mut buf) {
                    let _ = s.write_all(&buf[..n]);
                }
            });
        }
    });
    let port = free_port();
    let config = format!(
        r#"{{"log":{{"level":"info"}},"inbounds":[{{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":{port}}}],"outbounds":[{{"type":"direct","tag":"direct"}}]}}"#
    );
    std::fs::write(dir.join("config.json"), &config).unwrap();
    let mut child = Command::new(bin())
        .args(["run", "-c", "config.json"])
        .current_dir(&dir)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_port(port, &mut child);
    // SOCKS5 handshake to echo.
    let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.write_all(&[5, 1, 0]).unwrap();
    let mut buf = [0u8; 2];
    s.read_exact(&mut buf).unwrap();
    assert_eq!(buf, [5, 0]);
    let mut req = vec![5, 1, 0, 1, 127, 0, 0, 1];
    req.extend_from_slice(&echo_port.to_be_bytes());
    s.write_all(&req).unwrap();
    let mut reply = [0u8; 10];
    s.read_exact(&mut reply).unwrap();
    assert_eq!(reply[1], 0);
    s.write_all(b"ping").unwrap();
    let mut pong = [0u8; 4];
    s.read_exact(&mut pong).unwrap();
    assert_eq!(&pong, b"ping");
    drop(s);
    // SIGHUP reload: same port must come back.
    unsafe { libc_kill(child.id() as i32, 1) };
    std::thread::sleep(Duration::from_millis(300));
    wait_port(port, &mut child);
    // SIGHUP with a broken new config: precheck fails while
    // the old instance keeps serving (cmd_run.go check-first);
    // the process must not exit and the port must stay up.
    std::fs::write(
        dir.join("config.json"),
        r#"{"outbounds":[{"type":"nope"}]}"#,
    )
    .unwrap();
    unsafe { libc_kill(child.id() as i32, 1) };
    std::thread::sleep(Duration::from_millis(500));
    assert!(
        child.try_wait().unwrap().is_none(),
        "bad-config reload killed the old instance"
    );
    let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.write_all(&[5, 1, 0]).unwrap();
    let mut buf = [0u8; 2];
    s.read_exact(&mut buf).unwrap();
    assert_eq!(buf, [5, 0], "old instance not serving after bad reload");
    drop(s);
    // Restoring a valid config reloads normally again.
    std::fs::write(dir.join("config.json"), &config).unwrap();
    unsafe { libc_kill(child.id() as i32, 1) };
    std::thread::sleep(Duration::from_millis(300));
    wait_port(port, &mut child);
    assert!(child.try_wait().unwrap().is_none());
    // SIGTERM graceful exit 0.
    unsafe { libc_kill(child.id() as i32, 15) };
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert_eq!(status.code(), Some(0));
            break;
        }
        assert!(Instant::now() < deadline, "did not exit on SIGTERM");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[cfg(unix)]
unsafe fn libc_kill(pid: i32, sig: i32) {
    extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    kill(pid, sig);
}

#[test]
fn check_network_namespace_construction_errors() {
    // common/netns NewManager: box.New construction errors
    // surface in `check` with upstream texts.
    let dir = tmpdir("netns-check");
    for (name, config, expected) in [
        (
            "missing-tag",
            r#"{"network_namespaces":[{"path":"/proc/self/ns/net"}]}"#,
            "network namespace: missing tag",
        ),
        (
            "dup",
            r#"{"network_namespaces":[{"tag":"a","path":"/proc/self/ns/net"},{"type":"unshare","tag":"a"}]}"#,
            "network namespace: duplicated tag: a",
        ),
        (
            "missing-path",
            r#"{"network_namespaces":[{"tag":"a"}]}"#,
            "network namespace[a]: missing path",
        ),
    ] {
        std::fs::write(dir.join("config.json"), config).unwrap();
        let (code, _, err) = run_cli(&["check", "-c", "config.json"], &dir);
        assert_eq!(code, 1, "{name}: {err}");
        assert!(err.contains(expected), "{name}: {err}");
    }
    std::fs::write(
        dir.join("config.json"),
        r#"{"network_namespaces":[{"tag":"a","path":"/proc/self/ns/net"}]}"#,
    )
    .unwrap();
    let (code, _, err) = run_cli(&["check", "-c", "config.json"], &dir);
    assert_eq!(code, 0, "{err}");
}

#[cfg(target_os = "linux")]
#[test]
fn run_unshare_network_namespace() {
    // `sing-box run` with an unshare namespace: rootless runs
    // re-exec through a user namespace (cmd_run_userns), the
    // holder is created, pid_file written, inbound binds in the
    // new namespace; SIGTERM exits 0 and removes the pid file.
    // Where user-namespace creation is disallowed the process
    // must fail explicitly instead of running without netns.
    let dir = tmpdir("netns-run");
    let pid_file = dir.join("holder.pid");
    let config = format!(
        r#"{{"log":{{"level":"info"}},"network_namespaces":[{{"type":"unshare","tag":"u","pid_file":"{}"}}],"inbounds":[{{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0,"netns":"u"}}],"outbounds":[{{"type":"direct","tag":"direct"}}]}}"#,
        pid_file.display()
    );
    std::fs::write(dir.join("config.json"), &config).unwrap();
    let mut child = Command::new(bin())
        .args(["run", "-c", "config.json"])
        .current_dir(&dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    let pid = loop {
        if let Ok(text) = std::fs::read_to_string(&pid_file) {
            if let Ok(pid) = text.trim().parse::<u32>() {
                break Some(pid);
            }
        }
        if let Some(status) = child.try_wait().unwrap() {
            assert_ne!(status.code(), Some(0), "exited 0 without creating netns");
            let mut err = String::new();
            if let Some(mut stderr) = child.stderr.take() {
                let _ = stderr.read_to_string(&mut err);
            }
            assert!(
                err.contains("network namespace")
                    || err.contains("user namespace")
                    || err.contains("unshare"),
                "explicit netns failure expected, got: {err}"
            );
            break None;
        }
        assert!(Instant::now() < deadline, "holder pid file never appeared");
        std::thread::sleep(Duration::from_millis(50));
    };
    if let Some(pid) = pid {
        let holder_ns = std::fs::read_link(format!("/proc/{pid}/ns/net")).unwrap();
        let self_ns = std::fs::read_link("/proc/self/ns/net").unwrap();
        assert_ne!(holder_ns, self_ns);
        unsafe { libc_kill(child.id() as i32, 15) };
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                assert_eq!(status.code(), Some(0));
                break;
            }
            assert!(Instant::now() < deadline, "did not exit on SIGTERM");
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(!pid_file.exists(), "pid file removed on close");
    }
}

#[test]
fn generate_ech_tailcat_pinsha256_schema() {
    let dir = tmpdir("generate2");
    // ech-keypair: ECH CONFIGS + ECH KEYS PEM, config parses back
    // through the kernel ECH config list parser via a config.
    let (code, out, err) = run_cli(&["generate", "ech-keypair", "public.example.com"], &dir);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("-----BEGIN ECH CONFIGS-----"), "{out}");
    assert!(out.contains("-----BEGIN ECH KEYS-----"), "{out}");
    let configs_pem = out.split("-----BEGIN ECH KEYS-----").next().unwrap();
    let config = serde_json::json!({
        "inbounds": [{
            "type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": 0,
            "tls": {"enabled": true, "server_name": "public.example.com",
                    "ech": {"enabled": true, "key": [out.clone()]}}
        }],
        "outbounds": [{"type": "direct", "tag": "direct"}]
    });
    std::fs::write(dir.join("ech.json"), config.to_string()).unwrap();
    let (code, _, err) = run_cli(&["check", "-c", "ech.json"], &dir);
    assert_eq!(code, 0, "ech keypair must be accepted: {err}");
    let _ = configs_pem;
    let (code, _, _) = run_cli(&["generate", "ech-keypair"], &dir);
    assert_eq!(code, 2);

    // tailcat-keypair: 5 lines, address in fd7a:115c:a1e0::/48.
    let (code, out, err) = run_cli(&["generate", "tailcat-keypair"], &dir);
    assert_eq!(code, 0, "{err}");
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 5, "{out}");
    for prefix in [
        "PrivateKey: ",
        "PublicKey: ",
        "DiscoKey: ",
        "PreSharedKey: ",
    ] {
        assert!(lines.iter().any(|l| l.starts_with(prefix)), "{out}");
    }
    let address = lines
        .iter()
        .find(|l| l.starts_with("Address: "))
        .unwrap()
        .trim_start_matches("Address: ");
    assert!(address.starts_with("fd7a:115c:a1e0:"), "{address}");

    // pinsha256 over a generated tls-keypair certificate.
    let (code, out, _) = run_cli(&["generate", "tls-keypair", "example.com"], &dir);
    assert_eq!(code, 0);
    let cert_start = out.find("-----BEGIN CERTIFICATE-----").unwrap();
    std::fs::write(dir.join("cert.pem"), &out[cert_start..]).unwrap();
    let (code, out, err) = run_cli(&["generate", "pinsha256", "cert.pem"], &dir);
    assert_eq!(code, 0, "{err}");
    let fingerprint = out.trim().strip_prefix("SHA256 fingerprint: ").unwrap();
    assert_eq!(fingerprint.len(), 64);
    assert!(fingerprint.chars().all(|c| c.is_ascii_hexdigit()));

    // schema: valid JSON, top-level keys + type enums; -o writes.
    let (code, out, err) = run_cli(&["schema"], &dir);
    assert_eq!(code, 0, "{err}");
    let schema: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert!(schema["properties"]["outbounds"].is_object());
    assert!(schema["properties"]["providers"].is_object());
    let outbound_types = schema["$defs"]["Outbound"]["properties"]["type"]["enum"]
        .as_array()
        .unwrap();
    assert!(outbound_types.iter().any(|t| t == "vless"));
    assert!(outbound_types.iter().any(|t| t == "cns"));
    let (code, _, err) = run_cli(&["schema", "-o", "schema.json"], &dir);
    assert_eq!(code, 0, "{err}");
    assert!(dir.join("schema.json").exists());
}

#[test]
fn rule_set_convert_adguard_and_upgrade() {
    let dir = tmpdir("convert");
    std::fs::write(
        dir.join("filter.txt"),
        "! comment\n||ads.example.com^\n@@||allowed.example.com^\n||tracker.example.net^$important\n/bad-regex[0-9]+/\n0.0.0.0 hosts.example.org\n",
    )
    .unwrap();
    let (code, _, err) = run_cli(
        &["rule-set", "convert", "filter.txt", "-t", "adguard"],
        &dir,
    );
    assert_eq!(code, 0, "{err}");
    assert!(dir.join("filter.srs").exists());
    // Converted SRS matches the blocked domain, not the exception.
    let (code, out, _) = run_cli(
        &[
            "rule-set",
            "match",
            "filter.srs",
            "www.ads.example.com",
            "-f",
            "binary",
        ],
        &dir,
    );
    assert_eq!(code, 0);
    assert_eq!(out.trim(), "true");
    let (code, out, _) = run_cli(
        &[
            "rule-set",
            "match",
            "filter.srs",
            "www.allowed.example.com",
            "-f",
            "binary",
        ],
        &dir,
    );
    assert_eq!(code, 0);
    assert_eq!(out.trim(), "false");
    // Missing/unknown type errors like official.
    let (code, _, err) = run_cli(&["rule-set", "convert", "filter.txt"], &dir);
    assert_eq!(code, 1);
    assert!(err.contains("source type is required"), "{err}");

    // upgrade: v1 -> v5 on stdout and -w; v3 already up-to-date.
    std::fs::write(
        dir.join("v1.json"),
        r#"{"version":1,"rules":[{"domain_suffix":["example.com"]}]}"#,
    )
    .unwrap();
    let (code, out, err) = run_cli(&["rule-set", "upgrade", "v1.json"], &dir);
    assert_eq!(code, 0, "{err}");
    let upgraded: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(upgraded["version"], 5);
    let (code, _, err) = run_cli(&["rule-set", "upgrade", "-w", "v1.json"], &dir);
    assert_eq!(code, 0, "{err}");
    let written: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("v1.json")).unwrap()).unwrap();
    assert_eq!(written["version"], 5);
    std::fs::write(
        dir.join("v3.json"),
        r#"{"version":3,"rules":[{"domain_suffix":["example.com"]}]}"#,
    )
    .unwrap();
    let (code, out, err) = run_cli(&["rule-set", "upgrade", "v3.json"], &dir);
    assert_eq!(code, 0);
    assert!(out.is_empty());
    assert!(err.contains("already up-to-date"), "{err}");
}

#[test]
fn tools_fetch_connect_synctime_and_api_client() {
    use std::io::{Read as _, Write as _};
    let dir = tmpdir("tools");
    // Local HTTP + NTP + echo servers.
    let http = TcpListener::bind("127.0.0.1:0").unwrap();
    let http_addr = http.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in http.incoming() {
            let Ok(mut stream) = stream else { break };
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
                );
            });
        }
    });
    std::fs::write(
        dir.join("config.json"),
        r#"{"outbounds":[{"type":"direct","tag":"direct"}]}"#,
    )
    .unwrap();
    let url = format!("http://{http_addr}/path");
    let (code, out, err) = run_cli(&["tools", "fetch", &url], &dir);
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, "hello");
    let (code, _, err) = run_cli(&["tools", "fetch", "ftp://example.com"], &dir);
    assert_eq!(code, 1);
    assert!(err.contains("unsupported scheme"), "{err}");

    // synctime against a local NTP responder.
    let ntp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let ntp_addr = ntp.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 48];
        if let Ok((_, peer)) = ntp.recv_from(&mut buf) {
            let mut response = [0u8; 48];
            response[0] = 0x24;
            let unix = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs() as u32;
            response[40..44].copy_from_slice(&(unix + 2_208_988_800).to_be_bytes());
            let _ = ntp.send_to(&response, peer);
        }
    });
    let server = format!("127.0.0.1:{}", ntp_addr.port());
    let (code, out, err) = run_cli(&["tools", "synctime", "-s", &server], &dir);
    assert_eq!(code, 0, "{err}");
    assert_eq!(out.len(), 25, "{out:?}"); // "2006-01-02 15:04:05 -0700"

    // api client against a real api service instance.
    let api_config = serde_json::json!({
        "inbounds": [{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": 0}],
        "outbounds": [
            {"type": "direct", "tag": "direct"},
            {"type": "selector", "tag": "sel", "outbounds": ["direct"], "default": "direct"}
        ],
        "services": [{"type": "api", "tag": "api", "listen": "127.0.0.1", "listen_port": 0}],
        "route": {"final": "sel"}
    });
    std::fs::write(dir.join("api.json"), api_config.to_string()).unwrap();
    let mut child = Command::new(bin())
        .args(["run", "-c", "api.json"])
        .current_dir(&dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Find the api port from the log output is unreliable; use a
    // fixed-free port instead by restarting with a chosen port.
    let _ = child.kill();
    let _ = child.wait();
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let api_port = probe.local_addr().unwrap().port();
    drop(probe);
    let mut api_config = api_config;
    api_config["services"][0]["listen_port"] = serde_json::json!(api_port);
    std::fs::write(dir.join("api.json"), api_config.to_string()).unwrap();
    let child_log = std::fs::File::create(dir.join("api-child.log")).unwrap();
    let mut child = Command::new(bin())
        .args(["run", "-c", "api.json"])
        .current_dir(&dir)
        .stdout(Stdio::null())
        .stderr(child_log)
        .spawn()
        .unwrap();
    let api_url = format!("http://127.0.0.1:{api_port}");
    // Wait for the listener before the first api call (each
    // call has a 30s idle timeout, so polling with it under
    // load can burn the whole deadline on one attempt).
    let tcp_deadline = Instant::now() + Duration::from_secs(30);
    while TcpListener::bind(("127.0.0.1", api_port)).is_ok() {
        assert!(Instant::now() < tcp_deadline, "api service never listened");
        std::thread::sleep(Duration::from_millis(100));
    }
    let deadline = Instant::now() + Duration::from_secs(30);
    let (code, out, err) = loop {
        let result = run_cli(&["api", "version", "--url", &api_url], &dir);
        if result.0 == 0 || Instant::now() > deadline {
            break result;
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    assert_eq!(
        code,
        0,
        "{err}; child log: {}",
        std::fs::read_to_string(dir.join("api-child.log")).unwrap_or_default()
    );
    assert!(!out.trim().is_empty());
    let (code, out, err) = run_cli(&["api", "group", "list", "--url", &api_url], &dir);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("sel"), "{out}");
    let (code, out, err) = run_cli(&["api", "mode", "list", "--url", &api_url], &dir);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("Rule"), "{out}");
    let (code, out, err) = run_cli(&["api", "ebpf", "--url", &api_url], &dir);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("Schema Version: 40"), "{out}");
    let (code, out, err) = run_cli(&["api", "status", "--url", &api_url], &dir);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("State:"), "{out}");
    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn tools_synctime_against_fake_ntp() {
    let dir = tmpdir("synctime");
    // cmd_tools_synctime.go against a fake NTP server:
    // transmit timestamp 2024-01-02T03:04:05Z.
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let mut buf = [0u8; 48];
        let (_, peer) = socket.recv_from(&mut buf).unwrap();
        let mut resp = [0u8; 48];
        resp[0] = 0x24; // LI=0 VN=4 mode=4
        let ntp_secs = 1_704_164_645u32 + 2_208_988_800;
        resp[40..44].copy_from_slice(&ntp_secs.to_be_bytes());
        socket.send_to(&resp, peer).unwrap();
    });
    let server = format!("127.0.0.1:{port}");
    let (code, out, err) = run_cli(
        &["tools", "synctime", "-s", &server, "-f", "2006-01-02"],
        &dir,
    );
    assert_eq!(code, 0, "{err}");
    // Local date may shift by timezone; the year stays 2024
    // for any real offset from Jan 2 03:04 UTC... except
    // UTC-12..-4 gives Jan 1, still 2024.
    assert!(out.starts_with("2024-01-0"), "{out}");
}

#[test]
fn check_covers_inbound_construction_validation() {
    // D-02: `check` (box.New construction) must reject
    // configs whose inbound constructors fail, instead of
    // passing check and only failing at start (or, for
    // trojan/anytls/naive, at first connection).
    let dir = tmpdir("construction-check");
    for (name, config, expected) in [
        (
            "hy2-no-tls",
            r#"{"inbounds":[{"type":"hysteria2","tag":"in","listen":"127.0.0.1","listen_port":0,"users":[{"password":"p"}]}]}"#,
            "hysteria2 inbound: tls.enabled is required",
        ),
        (
            "hy2-tls-disabled",
            r#"{"inbounds":[{"type":"hysteria2","tag":"in","listen":"127.0.0.1","listen_port":0,"users":[{"password":"p"}],"tls":{"enabled":false}}]}"#,
            "hysteria2 inbound: tls.enabled is required",
        ),
        (
            "hysteria-no-tls",
            r#"{"inbounds":[{"type":"hysteria","tag":"in","listen":"127.0.0.1","listen_port":0,"up_mbps":10,"down_mbps":10}]}"#,
            "hysteria inbound: tls.enabled is required",
        ),
        (
            "tuic-no-tls",
            r#"{"inbounds":[{"type":"tuic","tag":"in","listen":"127.0.0.1","listen_port":0,"users":[{"uuid":"00000000-0000-4000-8000-000000000001","password":"p"}]}]}"#,
            "tuic inbound: tls.enabled is required",
        ),
        (
            "trojan-no-tls",
            r#"{"inbounds":[{"type":"trojan","tag":"in","listen":"127.0.0.1","listen_port":0,"users":[{"password":"p"}]}]}"#,
            "trojan inbound: tls.enabled is required",
        ),
        (
            "anytls-no-tls",
            r#"{"inbounds":[{"type":"anytls","tag":"in","listen":"127.0.0.1","listen_port":0,"users":[{"password":"p"}]}]}"#,
            "anytls inbound: tls.enabled is required",
        ),
        (
            "naive-no-tls",
            r#"{"inbounds":[{"type":"naive","tag":"in","listen":"127.0.0.1","listen_port":0,"network":["tcp"],"users":[{"username":"u","password":"p"}]}]}"#,
            "naive inbound: tls.enabled is required",
        ),
        (
            "http-v3-no-tls",
            r#"{"inbounds":[{"type":"http","tag":"in","listen":"127.0.0.1","listen_port":0,"version":[3]}]}"#,
            "TLS is required for HTTP/3",
        ),
        (
            "vless-quic-transport-no-tls",
            r#"{"inbounds":[{"type":"vless","tag":"in","listen":"127.0.0.1","listen_port":0,"users":[{"uuid":"00000000-0000-4000-8000-000000000001"}],"transport":{"type":"quic"}}]}"#,
            "quic transport inbound: tls.enabled is required",
        ),
        (
            "hy2-masquerade-bad-url",
            r#"{"inbounds":[{"type":"hysteria2","tag":"in","listen":"127.0.0.1","listen_port":0,"users":[{"password":"p"}],"tls":{"enabled":true},"masquerade":{"type":"proxy","url":"://bad"}}]}"#,
            "masquerade",
        ),
        (
            "cloudflared-bad-token",
            r#"{"inbounds":[{"type":"cloudflared","tag":"in","token":"not-a-token"}]}"#,
            "cloudflared",
        ),
    ] {
        std::fs::write(dir.join("config.json"), config).unwrap();
        let (code, _, err) = run_cli(&["check", "-c", "config.json"], &dir);
        assert_eq!(code, 1, "{name}: check must fail: {err}");
        assert!(err.contains(expected), "{name}: {err}");
    }
    // Multiple construction problems are listed together.
    std::fs::write(
        dir.join("config.json"),
        r#"{"inbounds":[
            {"type":"hysteria2","tag":"a","listen":"127.0.0.1","listen_port":0,"users":[{"password":"p"}]},
            {"type":"tuic","tag":"b","listen":"127.0.0.1","listen_port":0,"users":[{"uuid":"00000000-0000-4000-8000-000000000001","password":"p"}]}
        ]}"#,
    )
    .unwrap();
    let (code, _, err) = run_cli(&["check", "-c", "config.json"], &dir);
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("hysteria2 inbound"), "{err}");
    assert!(err.contains("tuic inbound"), "{err}");
    // A plain mixed inbound still passes check.
    std::fs::write(
        dir.join("config.json"),
        r#"{"inbounds":[{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}],"outbounds":[{"type":"direct","tag":"direct"}]}"#,
    )
    .unwrap();
    let (code, _, err) = run_cli(&["check", "-c", "config.json"], &dir);
    assert_eq!(code, 0, "{err}");
}
