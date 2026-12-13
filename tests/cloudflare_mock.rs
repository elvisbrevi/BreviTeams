//! Tests the Cloudflare wizard against a mock API.

use std::sync::{Arc, Mutex};

use axum::{
    Json, Router,
    extract::{Request, State},
    http::StatusCode,
    response::IntoResponse,
};
use breviteams::cloudflare::{CfApi, SetupOptions, Zone};
use serde_json::{Value, json};

type Log = Arc<Mutex<Vec<(String, String, Value)>>>;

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
    let bytes = axum::body::to_bytes(req.into_body(), 1 << 20)
        .await
        .unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    log.lock()
        .unwrap()
        .push((method.clone(), path.clone(), body.clone()));
    if auth != "Bearer cf-test-token" {
        return (
            StatusCode::UNAUTHORIZED,
            Json(
                json!({"success": false, "errors": [{"code": 10000, "message": "Authentication error"}]}),
            ),
        );
    }
    let ok = |r: Value| {
        (
            StatusCode::OK,
            Json(json!({"success": true, "errors": [], "result": r})),
        )
    };
    let created = |p: &str| {
        log.lock()
            .unwrap()
            .iter()
            .filter(|(m, pp, _)| m == "POST" && pp == p)
            .map(|x| x.2["name"].clone())
            .collect::<Vec<_>>()
    };
    match (method.as_str(), path.as_str()) {
        ("GET", "/accounts/acc1/access/service_tokens") => {
            let r: Vec<Value> = created("/accounts/acc1/access/service_tokens")
                .into_iter()
                .take(1)
                .map(|n| json!({"id": "st1", "name": n, "client_id": "cid.access"}))
                .collect();
            ok(json!(r))
        }
        ("POST", "/accounts/acc1/access/service_tokens/st1/rotate") => {
            ok(json!({"id": "st1", "client_secret": "rotated"}))
        }
        // Policies get ids pol1, pol2… in creation order; apps are keyed by domain.
        ("GET", "/accounts/acc1/access/policies") => {
            let r: Vec<Value> = created("/accounts/acc1/access/policies")
                .into_iter()
                .enumerate()
                .map(|(i, n)| json!({"id": format!("pol{}", i + 1), "name": n}))
                .collect();
            ok(json!(r))
        }
        ("PUT", p) if p.starts_with("/accounts/acc1/access/policies/") => {
            ok(json!({"id": p.rsplit('/').next().unwrap()}))
        }
        ("GET", "/accounts/acc1/access/apps") => {
            let r: Vec<Value> = log
                .lock()
                .unwrap()
                .iter()
                .filter(|(m, pp, _)| m == "POST" && pp == "/accounts/acc1/access/apps")
                .enumerate()
                .map(|(i, x)| json!({"id": format!("app{}", i + 1), "domain": x.2["domain"], "name": x.2["name"]}))
                .chain([json!({"id": "mine", "domain": "teams.example.com", "name": "My own Access app"})])
                .collect();
            ok(json!(r))
        }
        ("PUT", p) if p.starts_with("/accounts/acc1/access/apps/") => {
            ok(json!({"id": p.rsplit('/').next().unwrap()}))
        }
        ("GET", "/user/tokens/verify") => ok(json!({"id": "tok123", "status": "active"})),
        // Like the real API: `name=` filters; new.com isn't on the account yet.
        ("GET", "/zones") if query.contains("name=new.com") => ok(json!([])),
        ("GET", "/zones") => ok(json!([
            {"id": "z1", "name": "example.com", "status": "active", "account": {"id": "acc1", "name": "My account"}}
        ])),
        ("POST", "/zones") => ok(json!({
            "id": "z9", "name": body["name"], "status": "pending", "account": {"id": body["account"]["id"]},
            "name_servers": ["ada.ns.cloudflare.com", "bob.ns.cloudflare.com"]
        })),
        // Like the real API with its filters ignored: the client must pick by name and scope.
        ("GET", "/user/tokens/permission_groups") => ok(json!([
            {"id": "g-zone-access", "name": "Access: Apps and Policies Write", "scopes": ["com.cloudflare.api.account.zone"]},
            {"id": "g-settings", "name": "Account Settings Read", "scopes": ["com.cloudflare.api.account"]},
            {"id": "g-tunnel", "name": "Cloudflare Tunnel Write", "scopes": ["com.cloudflare.api.account"]},
            {"id": "g-access", "name": "Access: Apps and Policies Write", "scopes": ["com.cloudflare.api.account"]},
            {"id": "g-st", "name": "Access: Service Tokens Write", "scopes": ["com.cloudflare.api.account"]},
            {"id": "g-zone", "name": "Zone Read", "scopes": ["com.cloudflare.api.account.zone"]},
            {"id": "g-dns", "name": "DNS Write", "scopes": ["com.cloudflare.api.account.zone"]}
        ])),
        ("POST", "/user/tokens") => {
            ok(json!({"id": "new1", "name": body["name"], "value": "new-token-value"}))
        }
        ("GET", "/accounts/acc1/cfd_tunnel") => ok(json!([])),
        ("POST", "/accounts/acc1/cfd_tunnel") => {
            ok(json!({"id": "tun1", "name": body["name"], "token": "tunnel-token"}))
        }
        ("PUT", "/accounts/acc1/cfd_tunnel/tun1/configurations") => ok(json!({})),
        ("GET", "/zones/z1/dns_records") => ok(json!([])),
        ("POST", "/zones/z1/dns_records") => ok(json!({"id": "dns1"})),
        ("POST", "/accounts/acc1/access/service_tokens") => {
            ok(json!({"id": "st1", "client_id": "cid.access", "client_secret": "csecret"}))
        }
        ("POST", "/accounts/acc1/access/policies") => {
            ok(json!({"id": format!("pol{}", created("/accounts/acc1/access/policies").len())}))
        }
        ("POST", "/accounts/acc1/access/apps") => {
            let n = log
                .lock()
                .unwrap()
                .iter()
                .filter(|(m, pp, _)| m == "POST" && pp == "/accounts/acc1/access/apps")
                .count();
            ok(json!({"id": format!("app{n}")}))
        }
        ("DELETE", "/user/tokens/old1") => ok(json!({"id": "old1"})),
        ("DELETE", p) if p.starts_with("/accounts/acc1/access/") => ok(json!({})),
        ("GET", _) => ok(json!([])),
        _ => (
            StatusCode::NOT_FOUND,
            Json(json!({"success": false, "errors": [{"code": 7003, "message": "no route"}]})),
        ),
    }
}

/// Starts the mock API. Returns its base URL and the request log.
async fn mock_api() -> (String, Log) {
    let log: Log = Arc::default();
    let app = Router::new().fallback(handler).with_state(log.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (base, log)
}

#[tokio::test(flavor = "multi_thread")]
async fn token_and_domain_against_mock_api() {
    let (base, log) = mock_api().await;
    let ((id, value, ns), zone) = tokio::task::spawn_blocking(move || {
        let api = CfApi::with_base("cf-test-token", &base);
        let (id, value) = api.create_token("breviteams").unwrap();
        let (zone, ns) = api.create_zone("acc1", "new.com").unwrap();
        api.delete_token("old1").unwrap();
        // Already gone (404): counts as deleted.
        api.delete_token("gone1").unwrap();
        ((id, value.to_string(), ns), zone)
    })
    .await
    .unwrap();
    assert_eq!(id, "new1");
    assert_eq!(value, "new-token-value");
    assert_eq!(zone.id, "z9");
    assert_eq!(zone.account_id, "acc1");
    assert_eq!(ns.len(), 2);

    let log = log.lock().unwrap();
    let body = &log
        .iter()
        .find(|(m, p, _)| m == "POST" && p == "/user/tokens")
        .unwrap()
        .2;
    assert_eq!(body["name"], "breviteams");
    let ids = |i: usize, resource: &str| -> Vec<String> {
        let p = &body["policies"][i];
        assert_eq!(p["resources"][resource], "*");
        p["permission_groups"]
            .as_array()
            .unwrap()
            .iter()
            .map(|g| g["id"].as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(
        ids(0, "com.cloudflare.api.account.*"),
        ["g-settings", "g-tunnel", "g-access", "g-st"]
    );
    assert_eq!(
        ids(1, "com.cloudflare.api.account.zone.*"),
        ["g-zone", "g-dns"]
    );
    let zone_body = &log
        .iter()
        .find(|(m, p, _)| m == "POST" && p == "/zones")
        .unwrap()
        .2;
    assert_eq!(zone_body["account"]["id"], "acc1");
}

#[tokio::test(flavor = "multi_thread")]
async fn setup_against_mock_api() {
    let (base, log) = mock_api().await;

    let res = tokio::task::spawn_blocking(move || {
        let bad = CfApi::with_base("other", &base);
        assert!(bad.verify().is_err());

        let api = CfApi::with_base("cf-test-token", &base);
        let zones = api.zones().unwrap();
        assert_eq!(
            zones,
            vec![Zone {
                id: "z1".into(),
                name: "example.com".into(),
                account_id: "acc1".into()
            }]
        );
        let opts = SetupOptions {
            account_id: "acc1".into(),
            zone: zones[0].clone(),
            hostname: "teams.example.com".into(),
            local_port: 7879,
            access: true,
        };
        let mut steps = Vec::new();
        let r = api.run_setup(&opts, |m| steps.push(m.to_string())).unwrap();
        // Second pass: rotates the Service Token and reuses the policy.
        let again = api.run_setup(&opts, |_| {}).unwrap();
        assert_eq!(again.cf_access_client_id.as_deref(), Some("cid.access"));
        assert_eq!(again.cf_access_client_secret.as_deref(), Some("rotated"));
        // Third pass without Access: removes what the earlier ones created.
        let r3 = api
            .run_setup(
                &SetupOptions {
                    access: false,
                    ..opts
                },
                |_| {},
            )
            .unwrap();
        assert!(r3.cf_access().is_none());
        (r, steps)
    })
    .await
    .unwrap();

    let (r, steps) = res;
    assert!(steps.len() >= 5);
    assert_eq!(r.tunnel_id, "tun1");
    assert_eq!(r.tunnel_token, "tunnel-token");
    assert_eq!(r.public_url(), "https://teams.example.com");
    assert_eq!(r.cf_access_client_id.as_deref(), Some("cid.access"));
    let log = log.lock().unwrap();
    let find = |m: &str, p: &str| {
        log.iter()
            .find(|(mm, pp, _)| mm == m && pp == p)
            .map(|x| x.2.clone())
    };
    let ingress = find("PUT", "/accounts/acc1/cfd_tunnel/tun1/configurations").unwrap();
    assert_eq!(
        ingress["config"]["ingress"][0]["hostname"],
        "teams.example.com"
    );
    assert_eq!(
        ingress["config"]["ingress"][1]["service"],
        "http_status:404"
    );
    let dns = find("POST", "/zones/z1/dns_records").unwrap();
    assert_eq!(dns["content"], "tun1.cfargotunnel.com");
    assert_eq!(dns["proxied"], true);
    let posts = |p: &str| {
        log.iter()
            .filter(|(m, pp, _)| m == "POST" && pp == p)
            .map(|x| x.2.clone())
            .collect::<Vec<_>>()
    };
    let pols = posts("/accounts/acc1/access/policies");
    assert_eq!(pols[0]["include"][0]["service_token"]["token_id"], "st1");
    // Anthropic's ranges bypass Access (claude.ai connectors sign in with OAuth).
    assert_eq!(pols[1]["decision"], "bypass");
    assert_eq!(pols[1]["include"][0]["ip"]["ip"], "160.79.104.0/21");
    assert_eq!(pols[2]["include"][0]["everyone"], json!({}));
    let apps = posts("/accounts/acc1/access/apps");
    assert_eq!(apps[0]["domain"], "teams.example.com");
    assert_eq!(apps[0]["policies"][0]["id"], "pol1");
    assert_eq!(apps[0]["policies"][1]["id"], "pol2");
    assert_eq!(apps[1]["domain"], "teams.example.com/authorize");
    assert_eq!(apps[1]["policies"][0]["id"], "pol3");
    let count = |m: &str, p: &str| log.iter().filter(|(mm, pp, _)| mm == m && pp == p).count();
    assert_eq!(count("POST", "/accounts/acc1/access/service_tokens"), 1);
    // The second run updates in place instead of creating duplicates.
    assert_eq!(count("POST", "/accounts/acc1/access/policies"), 3);
    assert_eq!(count("PUT", "/accounts/acc1/access/policies/pol1"), 1);
    assert_eq!(count("POST", "/accounts/acc1/access/apps"), 2);
    assert_eq!(count("PUT", "/accounts/acc1/access/apps/app2"), 1);
    // The run without Access deletes both apps, the 3 policies and the Service Token.
    for p in [
        "/accounts/acc1/access/apps/app1",
        "/accounts/acc1/access/apps/app2",
        "/accounts/acc1/access/policies/pol1",
        "/accounts/acc1/access/policies/pol2",
        "/accounts/acc1/access/policies/pol3",
        "/accounts/acc1/access/service_tokens/st1",
    ] {
        assert_eq!(count("DELETE", p), 1, "{p}");
    }
    assert_eq!(count("DELETE", "/accounts/acc1/access/apps/mine"), 0);
}
