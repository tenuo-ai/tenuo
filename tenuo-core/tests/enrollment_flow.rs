use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

struct ProcessGuard(std::process::Child);

impl Drop for ProcessGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn test_enrollment_flow() {
    // 1. Build binaries
    // tenuo-control requires: control-plane, server
    // tenuo-orchestrator requires: control-plane, data-plane, http-client
    let status = Command::new("cargo")
        .args([
            "build",
            "--bin",
            "tenuo-control",
            "--bin",
            "tenuo-orchestrator",
            "--features",
            "control-plane data-plane server http-client",
        ])
        .status()
        .expect("Failed to build binaries");
    assert!(status.success(), "Build failed");

    // 2. Start Control Plane
    let control = Command::new("target/debug/tenuo-control")
        .env("TENUO_BIND_ADDR", "127.0.0.1:8084") // Use different port
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("Failed to start control plane");

    // Wrap in guard to ensure cleanup on panic
    let mut control_guard = ProcessGuard(control);

    // 3. Read stdout to find ENROLLMENT TOKEN
    let stdout = control_guard
        .0
        .stdout
        .take()
        .expect("Failed to open stdout");
    let stderr = control_guard
        .0
        .stderr
        .take()
        .expect("Failed to open stderr");
    let reader = BufReader::new(stdout);
    let err_reader = BufReader::new(stderr);

    // Spawn a thread to read stdout so we don't block
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        for line in reader.lines().map_while(Result::ok) {
            println!("[CONTROL] {}", line);
            if line.contains("ENROLLMENT TOKEN:") {
                let parts: Vec<&str> = line.split("ENROLLMENT TOKEN: ").collect();
                if parts.len() > 1 {
                    let token = parts[1].trim().trim_matches('║').trim();
                    tx.send(token.to_string()).unwrap();
                }
            }
        }
    });

    // Spawn a thread to read stderr
    thread::spawn(move || {
        for line in err_reader.lines().map_while(Result::ok) {
            eprintln!("[CONTROL ERR] {}", line);
        }
    });

    // Wait for token (timeout 10s)
    let enrollment_token = rx
        .recv_timeout(Duration::from_secs(10))
        .expect("Timed out waiting for enrollment token");
    println!("Found Enrollment Token: {}", enrollment_token);

    // 4. Start Orchestrator A with Token
    println!("Starting Orchestrator A...");
    let status_a = Command::new("target/debug/tenuo-orchestrator")
        .env("TENUO_ENROLLMENT_TOKEN", &enrollment_token)
        .env("TENUO_CONTROL_URL", "http://127.0.0.1:8084")
        .env("TENUO_WORKER_KEY_OUTPUT", "/tmp/worker_a.key")
        .env("TENUO_ADMIN_KEY_OUTPUT", "/tmp/admin_a.key")
        .env("TENUO_CHAIN_OUTPUT", "/tmp/chain_a.json")
        .status()
        .expect("Failed to start orchestrator A");
    assert!(status_a.success(), "Orchestrator A failed");

    // 5. Start Orchestrator B with SAME Token (Multi-Swarm Test)
    println!("Starting Orchestrator B (Multi-Swarm Test)...");
    let status_b = Command::new("target/debug/tenuo-orchestrator")
        .env("TENUO_ENROLLMENT_TOKEN", &enrollment_token)
        .env("TENUO_CONTROL_URL", "http://127.0.0.1:8084")
        .env("TENUO_WORKER_KEY_OUTPUT", "/tmp/worker_b.key")
        .env("TENUO_ADMIN_KEY_OUTPUT", "/tmp/admin_b.key")
        .env("TENUO_CHAIN_OUTPUT", "/tmp/chain_b.json")
        .status()
        .expect("Failed to start orchestrator B");
    assert!(status_b.success(), "Orchestrator B failed");

    // 6. Cleanup happens automatically via Drop
}

#[test]
fn a_supplied_enrollment_token_is_not_printed() {
    const TOKEN: &str = "supplied-token-that-must-stay-out-of-the-output";
    let status = Command::new("cargo")
        .args([
            "build",
            "--bin",
            "tenuo-control",
            "--features",
            "control-plane data-plane server http-client",
        ])
        .status()
        .expect("Failed to build binaries");
    assert!(status.success(), "Build failed");

    let mut control = Command::new("target/debug/tenuo-control")
        .env("TENUO_BIND_ADDR", "127.0.0.1:8085")
        .env("TENUO_ENROLLMENT_TOKEN", TOKEN)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("Failed to start control plane");

    // Everything it prints at startup is out once it is listening.
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while std::net::TcpStream::connect("127.0.0.1:8085").is_err() {
        if std::time::Instant::now() > deadline {
            let _ = control.kill();
            panic!("control plane did not start listening");
        }
        thread::sleep(Duration::from_millis(100));
    }
    control.kill().expect("Failed to stop control plane");
    let output = control.wait_with_output().expect("Failed to read output");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!said.contains(TOKEN), "the token was printed:\n{said}");
    assert!(said.contains("set from TENUO_ENROLLMENT_TOKEN"), "{said}");
}
