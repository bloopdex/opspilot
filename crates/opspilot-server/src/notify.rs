//! Notification channels (FR-24): alert transitions are queued per channel in `notifications` and delivered by a
//! background loop with retries. Channel URLs are sealed at rest ([`crate::crypto::Sealer`]) and sent through the
//! guarded HTTP client, which refuses cloud metadata addresses. Only the response status is kept, never the body.

use crate::api::Shared;
use crate::store;
use rusqlite::{Connection, params};
use serde_json::{Value as J, json};
use std::time::Duration;

pub const EVERY_SECS: u64 = 5;
const MAX_ATTEMPTS: i64 = 5;

fn rank(severity: &str) -> u8 {
    match severity {
        "critical" => 3,
        "major" => 2,
        _ => 1,
    }
}

/// Queues an alert transition for every enabled channel routed from its rule at or above the channel's severity.
pub fn queue_alert(
    db: &Connection,
    rule: i64,
    alert: i64,
    event: &str,
    payload: &J,
) -> rusqlite::Result<usize> {
    let severity = payload["severity"].as_str().unwrap_or("minor");
    let channels: Vec<(i64, String)> = db
        .prepare_cached(
            "SELECT c.id, c.min_severity FROM rule_channels rc JOIN channels c ON c.id = rc.channel_id
             WHERE rc.rule_id = ?1 AND c.enabled = 1",
        )?
        .query_map([rule], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    let now = store::now();
    let mut n = 0;
    for (id, min) in channels {
        if rank(severity) >= rank(&min) {
            db.execute(
                "INSERT INTO notifications (channel_id, alert_id, event, payload, status, next_at, created_at)
                 VALUES (?1, ?2, ?3, ?4, 'pending', ?5, ?5)",
                params![id, alert, event, payload.to_string(), now],
            )?;
            n += 1;
        }
    }
    Ok(n)
}

/// One line a person reads first, in every channel kind.
fn headline(p: &J) -> String {
    let event = p["event"].as_str().unwrap_or("");
    if event == "test" {
        return "OpsPilot test notification: this channel works.".into();
    }
    format!(
        "[{}] {} {}: {}",
        p["severity"].as_str().unwrap_or("").to_uppercase(),
        p["rule"].as_str().unwrap_or(""),
        event,
        p["message"].as_str().unwrap_or("")
    )
}

/// The request for a channel kind: (content type, body, extra headers).
pub fn render(kind: &str, p: &J) -> (&'static str, String, Vec<(&'static str, String)>) {
    let mut text = headline(p);
    if let Some(link) = p["link"].as_str() {
        text.push_str(&format!("\n{link}"));
    }
    match kind {
        // Slack reads <…> as links and mentions; escaped, the text is shown as written.
        "slack" => {
            let text = text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
            ("application/json", json!({ "text": text }).to_string(), vec![])
        }
        "discord" => (
            "application/json",
            // Discord caps content at 2000 characters; mentions are disabled.
            json!({ "content": text.chars().take(1900).collect::<String>(), "allowed_mentions": {"parse": []} })
                .to_string(),
            vec![],
        ),
        "ntfy" => {
            let priority = match p["severity"].as_str() {
                Some("critical") => "5",
                Some("major") => "4",
                _ => "3",
            };
            let tag = if p["event"] == "resolved" { "white_check_mark" } else { "warning" };
            (
                "text/plain",
                text,
                vec![("Title", "OpsPilot".into()), ("Priority", priority.into()), ("Tags", tag.into())],
            )
        }
        _ => ("application/json", p.to_string(), vec![]),
    }
}

/// Sends one notification. Err is what the delivery log shows.
fn send(url: &str, kind: &str, payload: &J) -> Result<(), String> {
    let (ctype, body, headers) = render(kind, payload);
    let agent = opspilot_core::net::check_client(
        Duration::from_secs(10),
        &format!("opspilot-notify/{}", opspilot_core::VERSION),
    );
    let mut req = agent.post(url).header("Content-Type", ctype);
    for (k, v) in headers {
        req = req.header(k, v);
    }
    match req.send(body.as_bytes()) {
        Ok(r) if r.status().is_success() => Ok(()),
        Ok(r) => Err(format!("the endpoint answered {}", r.status().as_u16())),
        Err(e) => Err(e.to_string()),
    }
}

/// Delivers what is due. The database lock is released while a request is in flight.
pub fn tick(s: &Shared) -> rusqlite::Result<usize> {
    let now = store::now();
    let due: Vec<(i64, i64, String, Vec<u8>, String, i64)> = s
        .db()
        .prepare_cached(
            "SELECT n.id, n.channel_id, c.kind, c.url_sealed, n.payload, n.attempts FROM notifications n
             JOIN channels c ON c.id = n.channel_id
             WHERE n.status = 'pending' AND n.next_at <= ?1 ORDER BY n.id LIMIT 20",
        )?
        .query_map([now], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?))
        })?
        .collect::<rusqlite::Result<_>>()?;
    let mut sent = 0;
    // A channel that just failed is not tried again in this pass: one dead endpoint must not hold up the others.
    let mut failing = std::collections::HashSet::new();
    for (id, channel, kind, sealed, payload, attempts) in due {
        if failing.contains(&channel) {
            continue;
        }
        let payload: J = serde_json::from_str(&payload).unwrap_or(J::Null);
        let result = match s.sealer.open(&sealed) {
            Some(url) => send(&url, &kind, &payload),
            None => Err("the channel URL cannot be unsealed (secrets.key changed?)".into()),
        };
        let attempts = attempts + 1;
        let db = s.db();
        match result {
            Ok(()) => {
                sent += 1;
                db.execute(
                    "UPDATE notifications SET status = 'sent', attempts = ?1, sent_at = ?2, last_error = NULL WHERE id = ?3",
                    params![attempts, store::now(), id],
                )?;
            }
            Err(e) => {
                failing.insert(channel);
                // 30 s, 1, 2, 4 min, then failed.
                let (status, next) = if attempts >= MAX_ATTEMPTS {
                    ("failed", now)
                } else {
                    ("pending", now + 30 * (1 << (attempts - 1)))
                };
                db.execute(
                    "UPDATE notifications SET status = ?1, attempts = ?2, next_at = ?3, last_error = ?4 WHERE id = ?5",
                    params![status, attempts, next, e.chars().take(500).collect::<String>(), id],
                )?;
            }
        }
    }
    // Delivered or abandoned notifications are kept 30 days.
    s.db().execute(
        "DELETE FROM notifications WHERE status <> 'pending' AND created_at < ?1",
        [now - 30 * 86_400],
    )?;
    Ok(sent)
}

pub async fn engine(state: Shared) {
    let mut every = tokio::time::interval(Duration::from_secs(EVERY_SECS));
    loop {
        every.tick().await;
        let s = state.clone();
        if let Ok(Err(e)) = tokio::task::spawn_blocking(move || tick(&s)).await {
            eprintln!("opspilot-server: notifications: {e}");
        }
    }
}

/// The active maintenance window covering a server (or, for `None`, a fleet-wide one): (id, name, blocks automation).
pub fn maintenance(
    db: &Connection,
    server: Option<i64>,
    now: i64,
) -> rusqlite::Result<Option<(i64, String, bool)>> {
    use rusqlite::OptionalExtension;
    db.query_row(
        "SELECT id, name, block_automation FROM maintenance
         WHERE starts_at <= ?2 AND ends_at > ?2
           AND ((server_id IS NULL AND group_id IS NULL) OR server_id = ?1
                OR group_id = (SELECT group_id FROM servers WHERE id = ?1))
         ORDER BY block_automation DESC, ends_at DESC LIMIT 1",
        params![server, now],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )
    .optional()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_kind_gets_its_own_format() {
        let p = json!({"event": "firing", "severity": "major", "rule": "cpu", "message": "cpu 97 % on web-1", "link": "https://ops/alerts"});
        let (t, b, _) = render("slack", &p);
        assert_eq!(t, "application/json");
        assert_eq!(
            serde_json::from_str::<J>(&b).unwrap()["text"],
            "[MAJOR] cpu firing: cpu 97 % on web-1\nhttps://ops/alerts"
        );
        let (_, b, _) = render("discord", &p);
        let d: J = serde_json::from_str(&b).unwrap();
        assert!(d["content"].as_str().unwrap().starts_with("[MAJOR]"));
        assert_eq!(d["allowed_mentions"]["parse"], json!([]));
        let (t, b, h) = render("ntfy", &p);
        assert_eq!(
            (t, b.lines().next().unwrap()),
            ("text/plain", "[MAJOR] cpu firing: cpu 97 % on web-1")
        );
        assert!(h.contains(&("Priority", "4".into())));
        let (_, b, _) = render("webhook", &p);
        assert_eq!(serde_json::from_str::<J>(&b).unwrap(), p);
        assert!(rank("critical") > rank("major") && rank("major") > rank("minor"));
        // Slack would turn <!channel> into a mention: it is shown as text.
        let (_, b, _) = render(
            "slack",
            &json!({"event": "firing", "severity": "minor", "rule": "r", "message": "<!channel> & co"}),
        );
        let text = serde_json::from_str::<J>(&b).unwrap()["text"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(
            text.contains("&lt;!channel&gt; &amp; co") && !text.contains("<!"),
            "{text}"
        );
    }
}
