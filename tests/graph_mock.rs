//! Tests the Teams tools against a mock Microsoft Graph and sign-in endpoint: what reaches
//! Graph when sending (card, mention, image, file), reading and editing.

use std::sync::{Arc, Mutex};

use axum::{
    Json, Router,
    extract::{Request, State},
    http::StatusCode,
    response::IntoResponse,
};
use breviteams::{MsSession, Vault, crypto::KdfParams, graph::Graph, tools};
use serde_json::{Value, json};

type Log = Arc<Mutex<Vec<(String, String, Value)>>>;

/// A 1×1 PNG.
const PNG: &str = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==";

async fn handler(State(log): State<Log>, req: Request) -> impl IntoResponse {
    let method = req.method().to_string();
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();
    let auth = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let bytes = axum::body::to_bytes(req.into_body(), 1 << 24)
        .await
        .unwrap();
    let body: Value =
        serde_json::from_slice(&bytes).unwrap_or_else(|_| json!(String::from_utf8_lossy(&bytes)));
    log.lock()
        .unwrap()
        .push((method.clone(), format!("{path}?{query}"), body.clone()));
    if path.ends_with("/oauth2/v2.0/token") {
        return (
            StatusCode::OK,
            Json(
                json!({"access_token": "graph-access", "refresh_token": "rotated-refresh",
                "expires_in": 3600, "scope": "Chat.ReadWrite"}),
            ),
        );
    }
    if auth != "Bearer graph-access" {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": {"code": "InvalidAuthenticationToken"}})),
        );
    }
    let ok = |v: Value| (StatusCode::OK, Json(v));
    let member = |id: &str, name: &str, email: &str| json!({"userId": id, "displayName": name, "email": email});
    match (method.as_str(), path.as_str()) {
        ("GET", "/me") => {
            ok(json!({"id": "u-me", "displayName": "Elvis", "userPrincipalName": "elvis@x.cl"}))
        }
        ("GET", "/chats/19:c1@thread.v2/members") => ok(json!({"value": [
            member("u-me", "Elvis", "elvis@x.cl"),
            member("u-ana", "Ana Pérez", "ana@x.cl"),
        ]})),
        ("PUT", p) if p.starts_with("/me/drive/root:/") => ok(json!({
            "id": "item1", "name": "informe.pdf", "parentReference": {"driveId": "drive1"}})),
        ("POST", "/drives/drive1/items/item1/invite") => ok(json!({"value": []})),
        ("GET", "/drives/drive1/items/item1") => ok(json!({
            "eTag": "\"{0B5E6A1C-7D9E-4F2A-9C3B-1A2B3C4D5E6F},1\"",
            "webDavUrl": "https://x-my.sharepoint.com/personal/elvis/Documents/Microsoft Teams Chat Files/informe.pdf",
            "name": "informe.pdf"})),
        ("POST", "/chats/19:c1@thread.v2/messages") => ok(json!({
            "id": "m-new", "chatId": "19:c1@thread.v2", "webUrl": "https://teams/m-new"})),
        ("POST", "/chats/19:c1@thread.v2/messages/replyWithQuote") => ok(json!({"id": "m-quote"})),
        ("GET", "/chats/19:c1@thread.v2/messages") => ok(json!({"value": [
            {"id": "m2", "createdDateTime": "2026-12-13T10:01:00Z", "messageType": "message",
             "from": {"user": {"id": "u-ana", "displayName": "Ana Pérez"}},
             "body": {"contentType": "html", "content": "<p>¿Lo revisaste?</p>"},
             "attachments": [], "reactions": [{"reactionType": "👍"}]},
            {"id": "m1", "createdDateTime": "2026-12-13T10:00:00Z", "messageType": "systemEventMessage",
             "body": {"content": "<systemEventMessage/>"}},
        ]})),
        ("PATCH", "/chats/19:c1@thread.v2/messages/m-new") => {
            (StatusCode::NO_CONTENT, Json(Value::Null))
        }
        ("POST", "/chats/19:c1@thread.v2/messages/m-new/setReaction") => {
            (StatusCode::NO_CONTENT, Json(Value::Null))
        }
        _ => (
            StatusCode::NOT_FOUND,
            Json(json!({"error": {"code": "NotFound", "message": format!("{method} {path}")}})),
        ),
    }
}

async fn mock() -> (String, Log) {
    let log: Log = Arc::default();
    let app = Router::new().fallback(handler).with_state(log.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (base, log)
}

fn signed_in(dir: &tempfile::TempDir) -> Arc<Mutex<Vault>> {
    let mut v = Vault::init_with_kdf(
        &dir.path().join("v.btv"),
        "pw",
        KdfParams::new_insecure_for_tests(),
    )
    .unwrap();
    v.set_microsoft(Some(MsSession {
        client_id: "client".into(),
        tenant: "organizations".into(),
        refresh_token: "first-refresh".into(),
        user_id: "u-me".into(),
        name: "Elvis".into(),
        upn: "elvis@x.cl".into(),
        scopes: "Chat.ReadWrite".into(),
    }))
    .unwrap();
    Arc::new(Mutex::new(v))
}

#[tokio::test(flavor = "multi_thread")]
async fn send_read_edit_against_mock_graph() {
    let (base, log) = mock().await;
    // SAFETY: set before any Graph client reads them; this file's only test.
    unsafe {
        std::env::set_var("BREVITEAMS_GRAPH_API", &base);
        std::env::set_var("BREVITEAMS_LOGIN_API", &base);
    }
    let dir = tempfile::tempdir().unwrap();
    let vault = signed_in(&dir);
    let v2 = vault.clone();
    let log2 = log.clone();
    tokio::task::spawn_blocking(move || {
        let graph = Graph::new(v2.clone());
        let write = tools::Context {
            local: false,
            can_write: true,
        };
        let chat = "19:c1@thread.v2";

        // A styled Markdown message with a mention, an image and a file.
        let out = tools::call(
            &graph,
            "send_message",
            &json!({"chat": chat, "markdown": "Hola @[Ana Pérez], va el **informe**",
                "images": [{"data": PNG, "alt": "punto"}],
                "files": [{"name": "informe.pdf", "data": "JVBERi0xLjQ="}],
                "importance": "high"}),
            write,
        )
        .unwrap();
        assert_eq!(out.value["id"], "m-new");

        // The refresh token Microsoft rotated was saved.
        let session = v2.lock().unwrap().microsoft().unwrap().unwrap();
        assert_eq!(session.refresh_token, "rotated-refresh");

        let log = log2.lock().unwrap().clone();
        let post = log
            .iter()
            .find(|(m, p, _)| m == "POST" && p.starts_with("/chats/19:c1@thread.v2/messages?"))
            .expect("the message was posted");
        let body = &post.2;
        let html = body["body"]["content"].as_str().unwrap();
        assert_eq!(body["body"]["contentType"], "html");
        // Mentions live in the HTML, so the Markdown goes as HTML, not as a card.
        assert!(html.contains("<at id=\"0\">Ana Pérez</at>"), "{html}");
        assert!(html.contains("<b>informe</b>"), "{html}");
        assert_eq!(body["mentions"][0]["mentioned"]["user"]["id"], "u-ana");
        assert!(html.contains("../hostedContents/1/$value"), "{html}");
        assert_eq!(
            body["hostedContents"][0]["@microsoft.graph.temporaryId"],
            "1"
        );
        assert_eq!(body["hostedContents"][0]["contentType"], "image/png");
        assert_eq!(body["importance"], "high");
        // The file: uploaded to OneDrive, shared with Ana only, attached by reference.
        let file = &body["attachments"][0];
        assert_eq!(file["contentType"], "reference");
        assert_eq!(file["id"], "0B5E6A1C-7D9E-4F2A-9C3B-1A2B3C4D5E6F");
        assert!(
            html.contains("<attachment id=\"0B5E6A1C-7D9E-4F2A-9C3B-1A2B3C4D5E6F\"></attachment>")
        );
        let upload = log.iter().find(|(m, _, _)| m == "PUT").unwrap();
        assert!(
            upload
                .1
                .contains("Microsoft%20Teams%20Chat%20Files/informe.pdf:/content"),
            "{}",
            upload.1
        );
        let invite = log.iter().find(|(_, p, _)| p.contains("/invite")).unwrap();
        assert_eq!(invite.2["recipients"], json!([{"email": "ana@x.cl"}]));
        assert_eq!(invite.2["sendInvitation"], false);

        // Plain Markdown goes as the styled card; a raw card goes as is.
        let card = json!({"type": "AdaptiveCard", "version": "1.5",
            "body": [{"type": "TextBlock", "text": "Hecho"}],
            "actions": [{"type": "Action.OpenUrl", "title": "Ver", "url": "https://x.cl"}]});
        tools::call(
            &graph,
            "send_message",
            &json!({"chat": chat, "markdown": "Listo", "card": card, "quote": ["m2"]}),
            write,
        )
        .unwrap();
        let log = log2.lock().unwrap().clone();
        let (_, _, quoted) = log
            .iter()
            .rev()
            .find(|(_, p, _)| p.contains("replyWithQuote"))
            .unwrap();
        assert_eq!(quoted["messageIds"], json!(["m2"]));
        let atts = quoted["replyMessage"]["attachments"].as_array().unwrap();
        assert_eq!(atts.len(), 2);
        let styled: Value = serde_json::from_str(atts[0]["content"].as_str().unwrap()).unwrap();
        assert_eq!(styled["body"][0]["text"], "Listo");
        let raw: Value = serde_json::from_str(atts[1]["content"].as_str().unwrap()).unwrap();
        assert_eq!(raw, card);

        // Reading: oldest first, who said what, system events marked as such.
        let read = tools::call(
            &graph,
            "read_messages",
            &json!({"chat": chat}),
            tools::Context {
                local: false,
                can_write: false,
            },
        )
        .unwrap();
        let msgs = read.value["messages"].as_array().unwrap();
        assert_eq!(msgs.len(), 2);
        assert_eq!(msgs[0]["type"], "systemEventMessage");
        assert_eq!(msgs[1]["from"], "Ana Pérez");
        assert_eq!(msgs[1]["text"], "¿Lo revisaste?");

        // Edit and react; a read-only token can't.
        tools::call(
            &graph,
            "edit_message",
            &json!({"chat": chat, "message": "m-new", "markdown": "Corregido", "style": false}),
            write,
        )
        .unwrap();
        tools::call(
            &graph,
            "react",
            &json!({"chat": chat, "message": "m-new", "emoji": "✅"}),
            write,
        )
        .unwrap();
        let log = log2.lock().unwrap().clone();
        let patch = log.iter().find(|(m, _, _)| m == "PATCH").unwrap();
        assert_eq!(patch.2["body"]["content"], "<p>Corregido</p>");
        let react = log
            .iter()
            .find(|(_, p, _)| p.contains("setReaction"))
            .unwrap();
        assert_eq!(react.2["reactionType"], "✅");
        assert!(
            tools::call(
                &graph,
                "react",
                &json!({"chat": chat, "message": "m-new", "emoji": "✅"}),
                tools::Context {
                    local: false,
                    can_write: false
                }
            )
            .is_err()
        );

        // A remote agent can't read the server's files by path.
        let Err(err) = tools::call(
            &graph,
            "send_message",
            &json!({"chat": chat, "files": [{"path": "/etc/passwd"}]}),
            write,
        ) else {
            panic!("a remote path was read");
        };
        assert!(err.to_string().contains("data"), "{err}");

        // The renewal asked for the app registration's permissions, and their answer
        // (Chat.ReadWrite) is what the session now has.
        let log = log2.lock().unwrap().clone();
        let renew = log.iter().find(|(_, p, _)| p.contains("/token")).unwrap();
        let form = renew.2.as_str().unwrap_or_default();
        assert!(
            form.contains("scope=https%3A%2F%2Fgraph.microsoft.com%2F.default+offline_access"),
            "{form}"
        );
        assert_eq!(
            v2.lock().unwrap().microsoft().unwrap().unwrap().scopes,
            "Chat.ReadWrite"
        );

        // With Kuroko's permissions: no editing, and a plain send doesn't read the members.
        let mut limited = v2.lock().unwrap().microsoft().unwrap().unwrap();
        limited.scopes = "User.Read Chat.Read ChatMessage.Send".into();
        v2.lock().unwrap().set_microsoft(Some(limited)).unwrap();
        let graph = Graph::new(v2.clone());
        let Err(err) = tools::call(
            &graph,
            "edit_message",
            &json!({"chat": chat, "message": "m-new", "markdown": "x"}),
            write,
        ) else {
            panic!("edited without Chat.ReadWrite");
        };
        assert!(err.to_string().contains("Chat.ReadWrite"), "{err}");
        let before = log2.lock().unwrap().len();
        tools::call(
            &graph,
            "send_message",
            &json!({"chat": chat, "markdown": "solo texto"}),
            write,
        )
        .unwrap();
        let log = log2.lock().unwrap().clone();
        assert!(
            log[before..]
                .iter()
                .all(|(_, p, _)| !p.contains("/members"))
        );
    })
    .await
    .unwrap();

    // Only Graph and the sign-in endpoint ever saw the token.
    assert!(
        log.lock()
            .unwrap()
            .iter()
            .all(|(_, p, _)| !p.contains("graph-access"))
    );
}
