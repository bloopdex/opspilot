//! Helpers shared by the end-to-end tests: the built binaries as child processes, and an HTTP session.
#![allow(dead_code)]

use serde_json::Value;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

pub fn bin(name: &str) -> PathBuf {
    // The test runs from somewhere under target/<profile> (deps/, or build/<crate>/<hash>/ with newer cargo build
    // directories); the binaries are in target/<profile>.
    let file = format!("{name}{}", std::env::consts::EXE_SUFFIX);
    let exe = std::env::current_exe().unwrap();
    exe.ancestors()
        .skip(1)
        .map(|d| d.join(&file))
        .find(|p| p.is_file())
        .unwrap_or_else(|| {
            panic!(
                "{file} not found above {}: run `cargo build --workspace` before the e2e tests",
                exe.display()
            )
        })
}

pub struct Proc {
    pub child: Child,
    pub lines: mpsc::Receiver<String>,
}

impl Proc {
    pub fn spawn(cmd: &mut Command) -> Proc {
        let mut child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let (tx, rx) = mpsc::channel();
        let err = child.stderr.take().unwrap();
        std::thread::spawn(move || {
            for l in BufReader::new(err).lines().map_while(Result::ok) {
                eprintln!("    | {l}");
                if tx.send(l).is_err() {
                    break;
                }
            }
        });
        Proc { child, lines: rx }
    }
    /// The first stderr line that satisfies `f`, within 30 s.
    pub fn wait_line(&self, f: impl Fn(&str) -> bool) -> String {
        let end = Instant::now() + Duration::from_secs(30);
        while Instant::now() < end {
            if let Ok(l) = self.lines.recv_timeout(Duration::from_millis(200))
                && f(&l)
            {
                return l;
            }
        }
        panic!("expected output did not appear");
    }
    pub fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for Proc {
    fn drop(&mut self) {
        self.stop();
    }
}

pub fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

pub fn server(data: &Path, port: u16) -> Proc {
    let p = Proc::spawn(Command::new(bin("opspilot-server")).args([
        "serve",
        "--bind",
        &format!("127.0.0.1:{port}"),
        "--data-dir",
        data.to_str().unwrap(),
    ]));
    p.wait_line(|l| l.contains("listening on"));
    p
}

pub struct Http {
    pub base: String,
    pub cookie: String,
    pub csrf: String,
    pub agent: ureq::Agent,
}

impl Http {
    pub fn call(&self, method: &str, path: &str, body: Value) -> (u16, Value) {
        let req = ureq::http::Request::builder()
            .method(method)
            .uri(format!("{}/api/v1{path}", self.base))
            .header("content-type", "application/json")
            .header("cookie", &self.cookie)
            .header("x-csrf-token", &self.csrf)
            .body(body.to_string())
            .unwrap();
        let mut res = self.agent.run(req).unwrap();
        let st = res.status().as_u16();
        (st, res.body_mut().read_json().unwrap_or(Value::Null))
    }
}

pub fn wait_until(what: &str, mut f: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(40);
    while Instant::now() < end {
        if f() {
            return;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    panic!("timed out waiting for {what}");
}
