//! Serves the built dashboard. Paths are resolved component by component inside the web directory (no `..`,
//! no absolute or drive paths); unknown paths get index.html so client-side routes load.

use axum::extract::Request;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use std::path::{Component, Path, PathBuf};

/// The file for a URL path, if it is a plain relative path inside `root`.
pub fn resolve(root: &Path, url_path: &str) -> Option<PathBuf> {
    let rel = url_path.trim_start_matches('/');
    if rel.contains('\\') || rel.contains(':') || rel.contains('\0') {
        return None;
    }
    let mut p = root.to_path_buf();
    for c in Path::new(rel).components() {
        match c {
            Component::Normal(x) => p.push(x),
            Component::CurDir => {}
            _ => return None,
        }
    }
    Some(p)
}

fn content_type(p: &Path) -> &'static str {
    match p.extension().and_then(|e| e.to_str()).unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "json" | "webmanifest" => "application/json",
        "woff2" => "font/woff2",
        "txt" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

pub async fn serve(root: PathBuf, req: Request) -> Response {
    let path = req.uri().path().to_string();
    let file = resolve(&root, &path).filter(|p| p.is_file());
    let (file, fallback) = match file {
        Some(f) => (f, false),
        // Asset requests that miss are 404s; anything else is a client route.
        None if path.starts_with("/assets/") => return StatusCode::NOT_FOUND.into_response(),
        None => (root.join("index.html"), true),
    };
    match tokio::fs::read(&file).await {
        Ok(bytes) => {
            // Hashed asset names never change content: cache them; everything else revalidates.
            let cache = if !fallback && path.starts_with("/assets/") {
                "public, max-age=31536000, immutable"
            } else {
                "no-cache"
            };
            (
                [
                    (header::CONTENT_TYPE, content_type(&file)),
                    (header::CACHE_CONTROL, cache),
                ],
                bytes,
            )
                .into_response()
        }
        Err(_) => (
            StatusCode::NOT_FOUND,
            "the dashboard is not built (see web/README.md)",
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn traversal_is_refused() {
        let root = Path::new("/srv/web");
        assert_eq!(
            resolve(root, "/assets/app.js"),
            Some(root.join("assets").join("app.js"))
        );
        for bad in [
            "/../secret.key",
            "/assets/../../x",
            "/C:/Windows/win.ini",
            "/a\\..\\b",
            "/%00",
        ] {
            let r = resolve(root, bad);
            assert!(
                r.is_none()
                    || r.as_ref()
                        .is_some_and(|p| p.starts_with(root) && !p.to_string_lossy().contains("..")),
                "{bad}: {r:?}"
            );
        }
        assert_eq!(resolve(root, "/../secret.key"), None);
    }
}
