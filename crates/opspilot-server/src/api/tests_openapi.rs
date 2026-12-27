//! docs/openapi.json against the implementation: every route and method, each operation's request body and query
//! parameters, and every request type's fields (and which are required) must match the source of the handlers.

use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

const SPEC: &str = include_str!("../../../../docs/openapi.json");
const METHODS: [&str; 5] = ["get", "post", "put", "patch", "delete"];

/// The index of the bracket closing the one at `open`.
fn closing(s: &str, open: usize) -> usize {
    let (o, c) = match s.as_bytes()[open] {
        b'(' => (b'(', b')'),
        _ => (b'{', b'}'),
    };
    let mut depth = 0;
    for (i, b) in s.bytes().enumerate().skip(open) {
        if b == o {
            depth += 1;
        } else if b == c {
            depth -= 1;
            if depth == 0 {
                return i;
            }
        }
    }
    panic!("unbalanced brackets");
}

/// `.route("path", get(a).post(b))` → (path, [(method, handler)]).
fn routes(src: &str) -> Vec<(String, Vec<(String, String)>)> {
    let mut out = vec![];
    let mut at = 0;
    while let Some(i) = src[at..].find(".route(").map(|i| i + at) {
        let end = closing(src, i + 6);
        let body = &src[i + 7..end];
        let path = body.split('"').nth(1).unwrap().to_string();
        let mut ops = vec![];
        for m in METHODS {
            let mut from = 0;
            while let Some(k) = body[from..].find(&format!("{m}(")).map(|k| k + from) {
                let before = body[..k].chars().last().unwrap_or(' ');
                from = k + m.len() + 1;
                if !(before.is_whitespace() || ".(,:".contains(before)) {
                    continue;
                }
                let handler: String = body[from..]
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '_' || *c == ':')
                    .collect();
                ops.push((
                    m.to_string(),
                    handler.rsplit("::").next().unwrap().to_string(),
                ));
            }
        }
        out.push((path, ops));
        at = end;
    }
    out
}

/// The type inside `Wrapper(x): Wrapper<T>` in a handler's signature.
fn extractor(sig: &str, wrapper: &str) -> Option<String> {
    let k = sig.find(&format!(": {wrapper}<"))? + wrapper.len() + 3;
    Some(sig[k..].split('>').next()?.to_string())
}

/// Deserialize structs: name → fields as (name, required).
fn structs(src: &str) -> BTreeMap<String, Vec<(String, bool)>> {
    let mut out = BTreeMap::new();
    for (i, _) in src.match_indices("#[derive(") {
        let attr_end = src[i..].find(")]").unwrap() + i;
        if !src[i..attr_end].contains("Deserialize") {
            continue;
        }
        let Some(s) = src[attr_end..].find("struct ").map(|k| k + attr_end) else {
            continue;
        };
        // Only the struct this derive belongs to (attributes may sit in between, nothing else).
        if src[attr_end..s].lines().skip(1).any(|l| {
            let l = l.trim();
            !(l.is_empty() || l.starts_with("#[") || l.starts_with("pub") || l.starts_with("///"))
        }) {
            continue;
        }
        let name: String = src[s + 7..]
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        let open = s + src[s..].find('{').unwrap();
        let mut fields = vec![];
        let mut default = false;
        for line in src[open + 1..closing(src, open)].lines() {
            let l = line.trim();
            if l.starts_with("#[serde(default") {
                default = true;
            }
            if l.starts_with("//") || l.starts_with('#') || !l.contains(':') {
                continue;
            }
            let l = l
                .trim_start_matches("pub(crate) ")
                .trim_start_matches("pub ");
            let (f, ty) = l.split_once(':').unwrap();
            fields.push((
                f.trim().to_string(),
                !ty.trim().starts_with("Option<") && !default,
            ));
            default = false;
        }
        out.insert(name, fields);
    }
    out
}

#[test]
fn openapi_matches_the_routes() {
    let spec: Value = serde_json::from_str(SPEC).expect("docs/openapi.json is JSON");
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/api");
    let mut sources = BTreeMap::new();
    for e in std::fs::read_dir(&dir).unwrap() {
        let p = e.unwrap().path();
        let name = p.file_name().unwrap().to_string_lossy().to_string();
        if name.ends_with(".rs") && !name.starts_with("tests") && name != "mod.rs" {
            sources.insert(name, std::fs::read_to_string(&p).unwrap());
        }
    }
    let mut types = BTreeMap::new();
    for src in sources.values() {
        for (name, fields) in structs(src) {
            if let Some(old) = types.insert(name.clone(), fields.clone()) {
                assert_eq!(old, fields, "two request types named {name} differ");
            }
        }
    }
    let schemas = &spec["components"]["schemas"];
    let mut implemented = BTreeSet::new();
    let mut problems = vec![];
    for (file, src) in &sources {
        let prefix = if file == "agent.rs" {
            "/agent/v1"
        } else {
            "/api/v1"
        };
        for (path, ops) in routes(src) {
            for (method, handler) in ops {
                let path = format!("{prefix}{path}");
                implemented.insert((method.clone(), path.clone()));
                let op = &spec["paths"][&path][&method];
                if op.is_null() {
                    problems.push(format!("{method} {path} is not in docs/openapi.json"));
                    continue;
                }
                for key in ["summary", "x-opspilot-role"] {
                    if op[key].as_str().is_none_or(str::is_empty) {
                        problems.push(format!("{method} {path}: no {key}"));
                    }
                }
                let f = src
                    .find(&format!("async fn {handler}("))
                    .unwrap_or_else(|| panic!("handler {handler} in {file}"));
                let sig = &src[f..closing(src, f + src[f..].find('(').unwrap())];
                let body = extractor(sig, "Body");
                let documented = op["requestBody"]["content"]["application/json"]["schema"]["$ref"]
                    .as_str()
                    .map(|r| r.rsplit('/').next().unwrap().to_string());
                if body != documented {
                    problems.push(format!(
                        "{method} {path}: request body {body:?} in the code, {documented:?} documented"
                    ));
                }
                let query: BTreeSet<String> = extractor(sig, "Q")
                    .map(|q| types[&q].iter().map(|f| f.0.clone()).collect())
                    .unwrap_or_default();
                let params: BTreeSet<String> = op["parameters"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|p| p["in"] == "query")
                    .map(|p| p["name"].as_str().unwrap().to_string())
                    .collect();
                if query != params {
                    problems.push(format!(
                        "{method} {path}: query {query:?} in the code, {params:?} documented"
                    ));
                }
            }
        }
    }
    let mut documented = BTreeSet::new();
    for (path, item) in spec["paths"].as_object().unwrap() {
        for method in item.as_object().unwrap().keys() {
            documented.insert((method.clone(), path.clone()));
        }
    }
    for (m, p) in documented.difference(&implemented) {
        problems.push(format!("{m} {p} is documented but not routed"));
    }
    for (name, s) in schemas.as_object().unwrap() {
        let Some(rust) = s["x-rust-struct"].as_str() else {
            continue;
        };
        let Some(fields) = types.get(rust) else {
            problems.push(format!("schema {name}: no request type {rust}"));
            continue;
        };
        let want: BTreeSet<&str> = fields.iter().map(|f| f.0.as_str()).collect();
        let have: BTreeSet<&str> = s["properties"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        if want != have {
            problems.push(format!(
                "schema {name}: fields {want:?} in the code, {have:?} documented"
            ));
        }
        let want: BTreeSet<&str> = fields
            .iter()
            .filter(|f| f.1)
            .map(|f| f.0.as_str())
            .collect();
        let have: BTreeSet<&str> = s["required"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|v| v.as_str().unwrap())
            .collect();
        if want != have {
            problems.push(format!(
                "schema {name}: required {want:?} in the code, {have:?} documented"
            ));
        }
    }
    assert!(
        implemented.len() > 90,
        "the route scan found only {}",
        implemented.len()
    );
    assert!(
        problems.is_empty(),
        "docs/openapi.json is out of date:\n{}",
        problems.join("\n")
    );
}
