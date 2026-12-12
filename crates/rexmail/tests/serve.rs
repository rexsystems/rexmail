//! The real binary: it serves, passes its own health check, hands out
//! settings for mail apps and stops cleanly.

#![cfg(unix)]

use std::net::TcpListener;
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

fn rexmail(config: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rexmail"))
        .arg("-c")
        .arg(config)
        .args(args)
        .output()
        .unwrap()
}

/// Stops the server if a test fails halfway.
struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn serves_passes_its_health_check_and_stops_on_sigterm() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("rexmail.toml");
    // Held together, so the ports are all different.
    let held: Vec<TcpListener> = (0..5)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let port = |i: usize| held[i].local_addr().unwrap();
    let text = format!(
        "[server]\nhostname = \"mail.example.com\"\ndata_dir = {:?}\n\
         [listen]\nsmtp = \"{}\"\nimap = \"{}\"\nsubmissions = \"{}\"\n\
         https = \"{}\"\nhttp = \"{}\"\n",
        dir.path().join("data"),
        port(0),
        port(1),
        port(2),
        port(3),
        port(4),
    );
    std::fs::write(&config, text).unwrap();
    drop(held);

    let out = rexmail(&config, &["healthcheck"]);
    assert!(!out.status.success(), "nothing runs yet");
    assert!(String::from_utf8_lossy(&out.stderr).contains("smtp on"));

    let mut server = Server(
        Command::new(env!("CARGO_BIN_EXE_rexmail"))
            .arg("-c")
            .arg(&config)
            .arg("serve")
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let start = Instant::now();
    loop {
        let out = rexmail(&config, &["healthcheck"]);
        if out.status.success() {
            break;
        }
        assert!(server.0.try_wait().unwrap().is_none(), "serve stopped");
        assert!(
            start.elapsed() < Duration::from_secs(60),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        std::thread::sleep(Duration::from_millis(200));
    }

    let pid = server.0.id().to_string();
    assert!(
        Command::new("kill")
            .args(["-TERM", &pid])
            .status()
            .unwrap()
            .success()
    );
    let start = Instant::now();
    let status = loop {
        if let Some(status) = server.0.try_wait().unwrap() {
            break status;
        }
        assert!(start.elapsed() < Duration::from_secs(10), "still running");
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(status.success(), "{status}");
}

#[test]
fn domain_add_lists_the_records_mail_apps_need() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("rexmail.toml");
    std::fs::write(
        &config,
        format!(
            "[server]\nhostname = \"mail.example.com\"\ndata_dir = {:?}\n",
            dir.path().join("data")
        ),
    )
    .unwrap();
    let out = rexmail(&config, &["domain", "add", "Example.com"]);
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    for line in [
        "SRV   _imaps._tcp.example.com",
        "0 1 993 mail.example.com",
        "SRV   _autodiscover._tcp.example.com",
        "CNAME autoconfig.example.com",
    ] {
        assert!(text.contains(line), "{line} not in:\n{text}");
    }
}
