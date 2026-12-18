use serde_json::{Value, json};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use uuid::Uuid;

fn odin_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_odin"))
}

struct TestEnv {
    root: PathBuf,
    data_dir: PathBuf,
    sock: PathBuf,
    daemon: Child,
}

impl TestEnv {
    fn start() -> Self {
        let short_id = &Uuid::new_v4().to_string()[..8];
        #[cfg(unix)]
        let root = PathBuf::from(format!("/tmp/odin-e2e-{short_id}"));
        #[cfg(windows)]
        let root = std::env::temp_dir().join(format!("odin-e2e-{short_id}"));
        let data_dir = root.join("data");
        #[cfg(unix)]
        let sock = root.join("odin.sock");
        #[cfg(windows)]
        let sock = root.join("odin.ipc.json");
        fs::create_dir_all(&data_dir).unwrap();

        let mut daemon = Command::new(odin_bin())
            .env("ODIN_DATA_DIR", &data_dir)
            .args([
                "--socket",
                sock.to_str().unwrap(),
                "daemon",
                "--headless",
                "--no-cards",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn odin daemon");

        // Wait up to 3s for Unix socket
        for _ in 0..30 {
            if sock.exists() {
                break;
            }
            if let Ok(Some(_)) = daemon.try_wait() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        if !sock.exists() {
            let out = daemon.wait_with_output().unwrap();
            panic!(
                "daemon socket was not created; stderr: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }

        Self {
            root,
            data_dir,
            sock,
            daemon,
        }
    }

    fn cli(&self, args: &[&str]) -> std::process::Output {
        Command::new(odin_bin())
            .env("ODIN_DATA_DIR", &self.data_dir)
            .arg("--socket")
            .arg(&self.sock)
            .args(args)
            .output()
            .expect("run odin cli")
    }

    fn mcp_session(&self, requests: &[Value]) -> Vec<Value> {
        let mut child = Command::new(odin_bin())
            .env("ODIN_DATA_DIR", &self.data_dir)
            .args([
                "--socket",
                self.sock.to_str().unwrap(),
                "mcp",
                "--no-auto-spawn",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn odin mcp");

        {
            let mut stdin = child.stdin.take().unwrap();
            for req in requests {
                writeln!(stdin, "{}", serde_json::to_string(req).unwrap()).unwrap();
            }
        }

        let stdout = child.stdout.take().unwrap();
        let responses: Vec<Value> = BufReader::new(stdout)
            .lines()
            .map_while(Result::ok)
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(&l).expect("valid json-rpc response"))
            .collect();

        let _ = child.wait();
        responses
    }
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        let _ = self.cli(&["stop"]);
        let _ = self.daemon.kill();
        let _ = self.daemon.wait();
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn end_to_end_focus_undo_vault_lease_and_pause() {
    let env = TestEnv::start();
    let project_dir = env.root.join("my_project");
    let other_dir = env.root.join("other_folder");
    fs::create_dir_all(&project_dir).unwrap();
    fs::create_dir_all(&other_dir).unwrap();

    // 1. Focus Odin on `my_project`
    let focus_out = env.cli(&["focus", project_dir.to_str().unwrap()]);
    assert!(
        focus_out.status.success(),
        "focus failed: stdout={} stderr={}",
        String::from_utf8_lossy(&focus_out.stdout),
        String::from_utf8_lossy(&focus_out.stderr)
    );

    // 2. MCP initialize + tools/list + write_file + edit_file + read_file inside focused folder
    let file_path = project_dir.join("hello.rs");
    let responses = env.mcp_session(&[
        json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} }),
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
        json!({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {
                "name": "write_file",
                "arguments": { "path": file_path, "content": "fn main() { println!(\"v1\"); }\n" }
            }
        }),
        json!({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {
                "name": "edit_file",
                "arguments": { "path": file_path, "old_text": "v1", "new_text": "v2" }
            }
        }),
        json!({
            "jsonrpc": "2.0", "id": 5, "method": "tools/call",
            "params": {
                "name": "read_file",
                "arguments": { "path": file_path }
            }
        }),
    ]);

    assert_eq!(responses.len(), 5);
    let tools = responses[1]["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 8);
    assert_eq!(responses[2]["result"]["isError"], json!(false));
    assert_eq!(responses[3]["result"]["isError"], json!(false));
    let read_text = responses[4]["result"]["content"][0]["text"].as_str().unwrap();
    assert!(read_text.contains("v2"));

    // 3. Auto-Undo restores v2 -> v1
    let undo_out = env.cli(&["undo"]);
    assert!(undo_out.status.success());
    assert!(fs::read_to_string(&file_path).unwrap().contains("v1"));

    // 4. Hard-Locked Vault blocks reading /System even when focused elsewhere
    let vault_resp = env.mcp_session(&[json!({
        "jsonrpc": "2.0", "id": 10, "method": "tools/call",
        "params": {
            "name": "read_file",
            "arguments": { "path": "/System/Library/CoreServices/SystemVersion.plist" }
        }
    })]);
    assert_eq!(vault_resp[0]["result"]["isError"], json!(true));
    assert!(
        vault_resp[0]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("Vault protection")
    );

    // 5. Time-Based Lease grants temporary access to `other_folder`
    let lease_out = env.cli(&[
        "lease",
        other_dir.to_str().unwrap(),
        "--minutes",
        "10",
        "--scope",
        "read-write",
    ]);
    assert!(lease_out.status.success());

    let leased_file = other_dir.join("notes.txt");
    let lease_resp = env.mcp_session(&[json!({
        "jsonrpc": "2.0", "id": 11, "method": "tools/call",
        "params": {
            "name": "write_file",
            "arguments": { "path": leased_file, "content": "temporary agreement works!" }
        }
    })]);
    assert_eq!(lease_resp[0]["result"]["isError"], json!(false));
    assert_eq!(
        fs::read_to_string(&leased_file).unwrap(),
        "temporary agreement works!"
    );

    // 6. Pause blocks all AI calls immediately
    let pause_out = env.cli(&["pause"]);
    assert!(pause_out.status.success());

    let paused_resp = env.mcp_session(&[json!({
        "jsonrpc": "2.0", "id": 12, "method": "tools/call",
        "params": {
            "name": "read_file",
            "arguments": { "path": file_path }
        }
    })]);
    assert_eq!(paused_resp[0]["result"]["isError"], json!(true));
    assert!(
        paused_resp[0]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("paused")
    );
}
