use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::atomic::{AtomicBool, Ordering},
    sync::{Arc, Mutex},
};

use axum::{
    Form, Json, Router,
    extract::{Path, State},
    response::IntoResponse,
    routing::{get, post},
};
use hostknot::{Clock, CloudflareEndpoints, Config, HostKnot};
use reqwest::{Client, StatusCode, redirect::Policy};
use serde_json::json;
use tempfile::TempDir;
use tokio::net::TcpListener;
use url::Url;

#[tokio::test]
async fn binding_submission_starts_cloudflare_authorization_when_tokens_are_missing() {
    let state = TempDir::new().unwrap();
    let config = Config::for_test(
        state.path(),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
    )
    .with_cloudflare_endpoints(CloudflareEndpoints {
        authorization: Url::parse("https://dash.cloudflare.test/oauth2/auth").unwrap(),
        token: Url::parse("https://dash.cloudflare.test/oauth2/token").unwrap(),
        api: Url::parse("https://api.cloudflare.test/client/v4/").unwrap(),
    });
    let running = HostKnot::start(config).await.unwrap();
    let base = format!("http://{}", running.admin_addr());
    let client = Client::builder()
        .redirect(Policy::none())
        .cookie_store(true)
        .build()
        .unwrap();
    let bootstrap = running.bootstrap_token().unwrap();
    client
        .post(format!("{base}/setup"))
        .form(&[
            ("token", bootstrap.as_str()),
            ("password", "correct horse battery staple"),
            ("acme_email", "operator@example.com"),
        ])
        .send()
        .await
        .unwrap();

    let provider_page = client
        .get(format!("{base}/providers/cloudflare"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    client
        .post(format!("{base}/providers/cloudflare/configure"))
        .form(&[
            ("csrf", hidden_value(&provider_page, "csrf").as_str()),
            ("client_id", "private-client-id"),
            ("client_secret", "private-client-secret"),
            ("scopes", "zone.read dns.write offline_access"),
        ])
        .send()
        .await
        .unwrap();

    let binding_page = client
        .get(format!("{base}/bindings/new"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let response = client
        .post(format!("{base}/bindings"))
        .form(&[
            ("csrf", hidden_value(&binding_page, "csrf").as_str()),
            ("hostname", "needs-auth.example.com"),
            ("upstream_scheme", "http"),
            ("upstream_port", "8080"),
            ("proxied", "true"),
            ("replace_existing", "false"),
        ])
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        response.headers()["location"],
        "/providers/cloudflare/connect/start"
    );

    let start = client
        .get(format!("{base}/providers/cloudflare/connect/start"))
        .send()
        .await
        .unwrap();
    assert_eq!(start.status(), StatusCode::OK);
    let start_page = start.text().await.unwrap();
    let connect_path = start_page
        .split("url=")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("start page redirects to the connect URL")
        .to_owned();
    assert!(connect_path.starts_with("/providers/cloudflare/connect?csrf="));

    // Without the session's CSRF token, starting authorization is refused:
    // a cross-site link must not be able to begin it.
    for forged in [
        "/providers/cloudflare/connect".to_owned(),
        "/providers/cloudflare/connect?csrf=forged".to_owned(),
    ] {
        let refused = client.get(format!("{base}{forged}")).send().await.unwrap();
        assert_eq!(refused.status(), StatusCode::FORBIDDEN, "{forged}");
    }

    let connect = client
        .get(format!("{base}{connect_path}"))
        .send()
        .await
        .unwrap();
    assert_eq!(connect.status(), StatusCode::SEE_OTHER);
    let authorization = Url::parse(connect.headers()["location"].to_str().unwrap()).unwrap();
    assert_eq!(authorization.host_str(), Some("dash.cloudflare.test"));
    let query: HashMap<_, _> = authorization.query_pairs().into_owned().collect();
    assert_eq!(query["client_id"], "private-client-id");
    assert_eq!(query["response_type"], "code");
    assert_eq!(query["code_challenge_method"], "S256");

    let dashboard = client
        .get(&base)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(dashboard.contains("needs-auth.example.com"));
    assert!(dashboard.contains("dns_pending"));

    running.shutdown().await;
}

#[tokio::test]
async fn cloudflare_oauth_uses_pkce_and_rejects_callback_replay() {
    let token_grants = Arc::new(Mutex::new(Vec::new()));
    let rate_limited = Arc::new(AtomicBool::new(false));
    let fake_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fake_addr = fake_listener.local_addr().unwrap();
    let fake = Router::new()
        .route(
            "/oauth2/token",
            post(|State(grants): State<Arc<Mutex<Vec<String>>>>, Form(form): Form<HashMap<String, String>>| async move {
                let grant = form["grant_type"].clone();
                grants.lock().unwrap().push(grant.clone());
                if grant == "authorization_code" {
                    assert_eq!(form["code"], "valid-code");
                    assert!(form["code_verifier"].len() >= 43);
                    Json(json!({
                        "access_token": "expired-access-token",
                        "refresh_token": "cf-refresh-token",
                        "expires_in": 0,
                        "token_type": "bearer",
                        "scope": "zone.read dns.write offline_access"
                    }))
                } else {
                    assert_eq!(form["refresh_token"], "cf-refresh-token");
                    Json(json!({
                        "access_token": "fresh-access-token",
                        "refresh_token": "rotated-refresh-token",
                        "expires_in": 3600,
                        "token_type": "bearer",
                        "scope": "zone.read dns.write offline_access"
                    }))
                }
            }),
        )
        .route(
            "/client/v4/zones",
            get({
                let rate_limited = rate_limited.clone();
                move |headers: axum::http::HeaderMap| {
                    let rate_limited = rate_limited.clone();
                    async move {
                        use axum::response::IntoResponse;
                        assert_eq!(headers["authorization"], "Bearer fresh-access-token");
                        if !rate_limited.swap(true, Ordering::SeqCst) {
                            return (
                                StatusCode::TOO_MANY_REQUESTS,
                                [("retry-after", "0")],
                                Json(json!({"success": false, "errors": [{"code": 1015, "message": "rate limited"}], "result": []})),
                            ).into_response();
                        }
                        Json(json!({"success": true, "errors": [], "result": [
                            {"id": "zone-1", "name": "example.com"}
                        ]})).into_response()
                    }
                }
            }),
        )
        .route(
            "/client/v4/zones/{zone}/dns_records",
            get(|| async { Json(json!({"success": true, "errors": [], "result": []})) })
                .post(|Path(_zone): Path<String>, Json(record): Json<serde_json::Value>| async move {
                    Json(json!({"success": true, "errors": [], "result": {
                        "id": "record-1", "type": record["type"], "name": record["name"],
                        "content": record["content"], "proxied": record["proxied"],
                        "ttl": 1, "comment": record["comment"]
                    }}))
                }),
        )
        .with_state(token_grants.clone());
    let fake_task = tokio::spawn(async move {
        axum::serve(fake_listener, fake).await.unwrap();
    });

    let state = TempDir::new().unwrap();
    let config = Config::for_test(
        state.path(),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
    )
    .with_cloudflare_endpoints(CloudflareEndpoints {
        authorization: Url::parse(&format!("http://{fake_addr}/oauth2/auth")).unwrap(),
        token: Url::parse(&format!("http://{fake_addr}/oauth2/token")).unwrap(),
        api: Url::parse(&format!("http://{fake_addr}/client/v4/")).unwrap(),
    });
    let running = HostKnot::start(config).await.unwrap();
    let base = format!("http://{}", running.admin_addr());
    let client = Client::builder()
        .redirect(Policy::none())
        .cookie_store(true)
        .build()
        .unwrap();
    let bootstrap = running.bootstrap_token().unwrap();
    client
        .post(format!("{base}/setup"))
        .form(&[
            ("token", bootstrap.as_str()),
            ("password", "correct horse battery staple"),
            ("acme_email", "operator@example.com"),
        ])
        .send()
        .await
        .unwrap();

    let provider_page = client
        .get(format!("{base}/providers/cloudflare"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let csrf = hidden_value(&provider_page, "csrf");
    assert!(provider_page.contains("/oauth/cloudflare/callback"));
    assert!(
        provider_page
            .contains(r#"href="https://dash.cloudflare.com/?to=%2F%3Aaccount%2Foauth-clients""#)
    );
    assert!(provider_page.contains("Create OAuth client in Cloudflare ↗"));

    let configured = client
        .post(format!("{base}/providers/cloudflare/configure"))
        .form(&[
            ("csrf", csrf.as_str()),
            ("client_id", "private-client-id"),
            ("client_secret", "private-client-secret"),
            ("scopes", "zone.read dns.write offline_access"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(configured.status(), StatusCode::SEE_OTHER);

    let configured_page = client
        .get(format!("{base}/providers/cloudflare"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(configured_page.contains("Authorize Cloudflare"));
    assert!(configured_page.contains("Change OAuth client credentials"));
    assert!(!configured_page.contains("Use these OAuth settings"));
    assert!(!configured_page.contains("Paste the generated credentials"));

    let cancelled_connect = client
        .get(format!("{base}/providers/cloudflare/connect?csrf={csrf}"))
        .send()
        .await
        .unwrap();
    let cancelled_authorization =
        Url::parse(cancelled_connect.headers()["location"].to_str().unwrap()).unwrap();
    let cancelled_query: HashMap<_, _> =
        cancelled_authorization.query_pairs().into_owned().collect();
    let cancelled_state = cancelled_query["state"].clone();
    let cancelled = client
        .get(format!(
            "{base}/oauth/cloudflare/callback?error=access_denied&state={cancelled_state}"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(cancelled.status(), StatusCode::BAD_REQUEST);
    let cancelled_replay = client
        .get(format!(
            "{base}/oauth/cloudflare/callback?code=valid-code&state={cancelled_state}"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(cancelled_replay.status(), StatusCode::BAD_REQUEST);

    let connect = client
        .get(format!("{base}/providers/cloudflare/connect?csrf={csrf}"))
        .send()
        .await
        .unwrap();
    assert_eq!(connect.status(), StatusCode::SEE_OTHER);
    let authorization = Url::parse(connect.headers()["location"].to_str().unwrap()).unwrap();
    let query: HashMap<_, _> = authorization.query_pairs().into_owned().collect();
    assert_eq!(query["client_id"], "private-client-id");
    assert_eq!(query["response_type"], "code");
    assert_eq!(query["code_challenge_method"], "S256");
    assert!(!query["code_challenge"].is_empty());
    let state_param = query["state"].clone();

    let callback = client
        .get(format!(
            "{base}/oauth/cloudflare/callback?code=valid-code&state={state_param}"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(callback.status(), StatusCode::SEE_OTHER);

    let connected = client
        .get(format!("{base}/providers/cloudflare"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(connected.contains("Connected"));

    let replay = client
        .get(format!(
            "{base}/oauth/cloudflare/callback?code=valid-code&state={state_param}"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(replay.status(), StatusCode::BAD_REQUEST);

    let forged = client
        .get(format!(
            "{base}/oauth/cloudflare/callback?code=valid-code&state=forged-state-value"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(forged.status(), StatusCode::BAD_REQUEST);

    let binding_page = client
        .get(format!("{base}/bindings/new"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let binding_csrf = hidden_value(&binding_page, "csrf");
    let binding = client
        .post(format!("{base}/bindings"))
        .form(&[
            ("csrf", binding_csrf.as_str()),
            ("hostname", "refresh.example.com"),
            ("upstream_scheme", "http"),
            ("upstream_port", "8080"),
            ("proxied", "true"),
            ("replace_existing", "false"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(binding.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        token_grants.lock().unwrap().as_slice(),
        ["authorization_code", "refresh_token"]
    );

    let provider_page = client
        .get(format!("{base}/providers/cloudflare"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let disconnect = client
        .post(format!("{base}/providers/cloudflare/disconnect"))
        .form(&[("csrf", hidden_value(&provider_page, "csrf"))])
        .send()
        .await
        .unwrap();
    assert_eq!(disconnect.status(), StatusCode::CONFLICT);
    assert!(disconnect.text().await.unwrap().contains("active bindings"));

    running.shutdown().await;
    fake_task.abort();
}

fn hidden_value(html: &str, name: &str) -> String {
    let marker = format!("name=\"{name}\" value=\"");
    let remainder = html.split_once(&marker).expect("hidden input").1;
    remainder.split_once('"').unwrap().0.to_owned()
}

#[tokio::test]
async fn reconnecting_requires_an_account_that_can_reach_existing_bindings() {
    // Two Cloudflare accounts: A owns example.com (zone-a), B does not.
    let fake_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fake_addr = fake_listener.local_addr().unwrap();
    let fake = Router::new()
        .route(
            "/oauth2/token",
            post(|Form(form): Form<HashMap<String, String>>| async move {
                let account = if form.get("code").map(String::as_str) == Some("account-b") {
                    "b"
                } else {
                    "a"
                };
                Json(json!({
                    "access_token": format!("token-{account}"),
                    "refresh_token": format!("refresh-{account}"),
                    "expires_in": 3600,
                    "token_type": "bearer",
                    "scope": "zone.read dns.write offline_access"
                }))
            }),
        )
        .route(
            "/client/v4/zones",
            get(|headers: axum::http::HeaderMap| async move {
                let zone = if headers["authorization"] == "Bearer token-b" {
                    json!({"id": "zone-b", "name": "other.example.net"})
                } else {
                    json!({"id": "zone-a", "name": "example.com"})
                };
                Json(json!({"success": true, "errors": [], "result": [zone]}))
            }),
        )
        .route(
            "/client/v4/zones/{zone}/dns_records",
            get(|| async { Json(json!({"success": true, "errors": [], "result": []})) }).post(
                |Json(record): Json<serde_json::Value>| async move {
                    Json(json!({"success": true, "errors": [], "result": {
                        "id": "record-1", "type": record["type"], "name": record["name"],
                        "content": record["content"], "proxied": record["proxied"],
                        "ttl": 1, "comment": record["comment"]
                    }}))
                },
            ),
        );
    let fake_task = tokio::spawn(async move {
        axum::serve(fake_listener, fake).await.unwrap();
    });

    let state = TempDir::new().unwrap();
    let config = Config::for_test(
        state.path(),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
    )
    .with_cloudflare_endpoints(CloudflareEndpoints {
        authorization: Url::parse(&format!("http://{fake_addr}/oauth2/auth")).unwrap(),
        token: Url::parse(&format!("http://{fake_addr}/oauth2/token")).unwrap(),
        api: Url::parse(&format!("http://{fake_addr}/client/v4/")).unwrap(),
    });
    let running = HostKnot::start(config).await.unwrap();
    let base = format!("http://{}", running.admin_addr());
    let client = Client::builder()
        .redirect(Policy::none())
        .cookie_store(true)
        .build()
        .unwrap();
    client
        .post(format!("{base}/setup"))
        .form(&[
            ("token", running.bootstrap_token().unwrap().as_str()),
            ("password", "correct horse battery staple"),
            ("acme_email", "operator@example.com"),
        ])
        .send()
        .await
        .unwrap();
    let csrf = hidden_value(
        &client
            .get(format!("{base}/providers/cloudflare"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "csrf",
    );
    let configure = || {
        client
            .post(format!("{base}/providers/cloudflare/configure"))
            .form(&[
                ("csrf", csrf.as_str()),
                ("client_id", "client"),
                ("client_secret", "secret"),
                ("scopes", "zone.read dns.write offline_access"),
            ])
            .send()
    };
    let authorize = |code: &'static str| {
        let client = client.clone();
        let base = base.clone();
        let csrf = csrf.clone();
        async move {
            let connect = client
                .get(format!("{base}/providers/cloudflare/connect?csrf={csrf}"))
                .send()
                .await
                .unwrap();
            let authorization =
                Url::parse(connect.headers()["location"].to_str().unwrap()).unwrap();
            let query: HashMap<_, _> = authorization.query_pairs().into_owned().collect();
            client
                .get(format!(
                    "{base}/oauth/cloudflare/callback?code={code}&state={}",
                    query["state"]
                ))
                .send()
                .await
                .unwrap()
                .status()
        }
    };

    configure().await.unwrap();
    assert_eq!(authorize("account-a").await, StatusCode::SEE_OTHER);
    let binding = client
        .post(format!("{base}/bindings"))
        .form(&[
            ("csrf", csrf.as_str()),
            ("hostname", "app.example.com"),
            ("upstream_scheme", "http"),
            ("upstream_port", "8080"),
            ("replace_existing", "false"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(binding.status(), StatusCode::SEE_OTHER);

    // Re-saving the client clears the tokens; account B cannot reach the
    // binding's zone, so connecting it is refused and nothing is stored.
    configure().await.unwrap();
    assert_eq!(authorize("account-b").await, StatusCode::BAD_REQUEST);
    let provider_page = client
        .get(format!("{base}/providers/cloudflare"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(!provider_page.contains("Connected"));
    // The original account still works (secret rotation stays possible).
    assert_eq!(authorize("account-a").await, StatusCode::SEE_OTHER);

    running.shutdown().await;
    fake_task.abort();
}

#[tokio::test]
async fn invalid_grant_refresh_clears_tokens_surfaces_ui_and_recovers_after_reauthorization() {
    let clock = Clock::system();
    let fake_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fake_addr = fake_listener.local_addr().unwrap();
    let fake = Router::new()
        .route(
            "/oauth2/token",
            post(|Form(form): Form<HashMap<String, String>>| async move {
                match form["grant_type"].as_str() {
                    "authorization_code" => {
                        let suffix = if form.get("code").map(String::as_str) == Some("reauth-code")
                        {
                            "v2"
                        } else {
                            "v1"
                        };
                        Json(json!({
                            "access_token": format!("access-{suffix}"),
                            "refresh_token": format!("refresh-{suffix}"),
                            "expires_in": 3600,
                            "token_type": "bearer",
                            "scope": "zone.read dns.write offline_access"
                        }))
                        .into_response()
                    }
                    "refresh_token" => (
                        StatusCode::BAD_REQUEST,
                        Json(json!({
                            "error": "invalid_grant",
                            "error_description": "refresh token expired"
                        })),
                    )
                        .into_response(),
                    other => panic!("unexpected grant_type: {other}"),
                }
            }),
        )
        .route(
            "/client/v4/zones",
            get(|| async {
                Json(json!({"success": true, "errors": [], "result": [
                    {"id": "zone-1", "name": "example.com"}
                ]}))
            }),
        )
        .route(
            "/client/v4/zones/{zone}/dns_records",
            get(|| async { Json(json!({"success": true, "errors": [], "result": []})) }).post(
                |Json(record): Json<serde_json::Value>| async move {
                    Json(json!({"success": true, "errors": [], "result": {
                        "id": format!("record-{}", record["name"].as_str().unwrap_or("x")),
                        "type": record["type"],
                        "name": record["name"],
                        "content": record["content"],
                        "proxied": record["proxied"],
                        "ttl": 1,
                        "comment": record["comment"]
                    }}))
                },
            ),
        );
    let fake_task = tokio::spawn(async move {
        axum::serve(fake_listener, fake).await.unwrap();
    });

    let state = TempDir::new().unwrap();
    let config = Config::for_test(
        state.path(),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
    )
    .with_clock(clock.clone())
    .with_cloudflare_endpoints(CloudflareEndpoints {
        authorization: Url::parse(&format!("http://{fake_addr}/oauth2/auth")).unwrap(),
        token: Url::parse(&format!("http://{fake_addr}/oauth2/token")).unwrap(),
        api: Url::parse(&format!("http://{fake_addr}/client/v4/")).unwrap(),
    });
    let running = HostKnot::start(config).await.unwrap();
    let base = format!("http://{}", running.admin_addr());
    let client = Client::builder()
        .redirect(Policy::none())
        .cookie_store(true)
        .build()
        .unwrap();
    client
        .post(format!("{base}/setup"))
        .form(&[
            ("token", running.bootstrap_token().unwrap().as_str()),
            ("password", "correct horse battery staple"),
            ("acme_email", "operator@example.com"),
        ])
        .send()
        .await
        .unwrap();

    let provider_page = client
        .get(format!("{base}/providers/cloudflare"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let csrf = hidden_value(&provider_page, "csrf");
    client
        .post(format!("{base}/providers/cloudflare/configure"))
        .form(&[
            ("csrf", csrf.as_str()),
            ("client_id", "client"),
            ("client_secret", "secret"),
            ("scopes", "zone.read dns.write offline_access"),
        ])
        .send()
        .await
        .unwrap();

    let authorize = |code: &'static str| {
        let client = client.clone();
        let base = base.clone();
        let csrf = csrf.clone();
        async move {
            let connect = client
                .get(format!("{base}/providers/cloudflare/connect?csrf={csrf}"))
                .send()
                .await
                .unwrap();
            assert_eq!(connect.status(), StatusCode::SEE_OTHER);
            let authorization =
                Url::parse(connect.headers()["location"].to_str().unwrap()).unwrap();
            let query: HashMap<_, _> = authorization.query_pairs().into_owned().collect();
            client
                .get(format!(
                    "{base}/oauth/cloudflare/callback?code={code}&state={}",
                    query["state"]
                ))
                .send()
                .await
                .unwrap()
                .status()
        }
    };

    assert_eq!(authorize("initial-code").await, StatusCode::SEE_OTHER);

    // Connected page still allows re-authorization and credential rotation
    // without disconnecting active bindings.
    let connected_page = client
        .get(format!("{base}/providers/cloudflare"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(connected_page.contains("Connected"));
    assert!(connected_page.contains("Re-authorize"));
    assert!(connected_page.contains("Change OAuth client credentials"));

    // Create an active binding while the initial access token is still valid.
    let first = client
        .post(format!("{base}/bindings"))
        .form(&[
            ("csrf", csrf.as_str()),
            ("hostname", "active.example.com"),
            ("upstream_scheme", "http"),
            ("upstream_port", "8080"),
            ("proxied", "true"),
            ("replace_existing", "false"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(first.status(), StatusCode::SEE_OTHER);

    // Expire the access token; the refresh token now returns 400 invalid_grant.
    clock.advance(3601);

    let second = client
        .post(format!("{base}/bindings"))
        .form(&[
            ("csrf", csrf.as_str()),
            ("hostname", "pending.example.com"),
            ("upstream_scheme", "http"),
            ("upstream_port", "8081"),
            ("proxied", "true"),
            ("replace_existing", "false"),
        ])
        .send()
        .await
        .unwrap();
    // Terminal refresh failure redirects to re-authorize instead of dead-ending.
    assert_eq!(second.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        second.headers()["location"],
        "/providers/cloudflare/connect/start"
    );

    // Provider page reflects that re-authorization is required rather than
    // falsely claiming Connected.
    let reauth_provider = client
        .get(format!("{base}/providers/cloudflare"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(reauth_provider.contains("Re-authorization required"));
    assert!(reauth_provider.contains("Authorize with Cloudflare"));
    assert!(!reauth_provider.contains("<strong>Connected</strong>"));

    // Dashboard shows the re-authorization banner, counts the errored pending
    // binding under Need attention, places the DNS error in the DNS column
    // (not Certificate), and logs the parsed OAuth detail.
    let dashboard = client
        .get(&base)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(dashboard.contains("Cloudflare authorization required"));
    assert!(dashboard.contains("<span>Need attention</span><strong>1</strong>"));
    assert!(dashboard.contains("invalid_grant: refresh token expired"));
    let pending_row = dashboard
        .split("<tr ")
        .find(|row| row.contains("pending.example.com"))
        .expect("pending binding row");
    let cert_cell = pending_row
        .split(r#"data-label="Certificate">"#)
        .nth(1)
        .and_then(|rest| rest.split("</td>").next())
        .expect("certificate cell");
    let dns_cell = pending_row
        .split(r#"data-label="DNS">"#)
        .nth(1)
        .and_then(|rest| rest.split("</td>").next())
        .expect("dns cell");
    assert!(!cert_cell.contains("DNS provider authorization is required"));
    assert!(dns_cell.contains("DNS provider authorization is required"));

    // Re-authorizing without disconnecting active bindings recovers and
    // nudges reconciliation so pending.example.com becomes Active.
    assert_eq!(authorize("reauth-code").await, StatusCode::SEE_OTHER);
    let mut recovered = false;
    for _ in 0..40 {
        let html = client
            .get(&base)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        let row = html
            .split("<tr ")
            .find(|row| row.contains("pending.example.com"))
            .unwrap_or_default();
        if row.contains(r#"class="pill active""#) {
            assert!(!html.contains("Cloudflare authorization required"));
            assert!(html.contains("<span>Need attention</span><strong>0</strong>"));
            recovered = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(
        recovered,
        "pending binding should become active after re-authorization"
    );

    running.shutdown().await;
    fake_task.abort();
}

#[tokio::test]
async fn non_terminal_refresh_failure_preserves_tokens_and_surfaces_oauth_detail() {
    let clock = Clock::system();
    let fake_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fake_addr = fake_listener.local_addr().unwrap();
    let fake = Router::new().route(
        "/oauth2/token",
        post(|Form(form): Form<HashMap<String, String>>| async move {
            match form["grant_type"].as_str() {
                "authorization_code" => Json(json!({
                    "access_token": "access-v1",
                    "refresh_token": "refresh-v1",
                    "expires_in": 60,
                    "token_type": "bearer",
                    "scope": "zone.read dns.write offline_access"
                }))
                .into_response(),
                "refresh_token" => (
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "error": "invalid_request",
                        "error_description": "unexpected parameter"
                    })),
                )
                    .into_response(),
                other => panic!("unexpected grant_type: {other}"),
            }
        }),
    );
    let fake_task = tokio::spawn(async move {
        axum::serve(fake_listener, fake).await.unwrap();
    });

    let state = TempDir::new().unwrap();
    let config = Config::for_test(
        state.path(),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
    )
    .with_clock(clock.clone())
    .with_cloudflare_endpoints(CloudflareEndpoints {
        authorization: Url::parse(&format!("http://{fake_addr}/oauth2/auth")).unwrap(),
        token: Url::parse(&format!("http://{fake_addr}/oauth2/token")).unwrap(),
        api: Url::parse(&format!("http://{fake_addr}/client/v4/")).unwrap(),
    });
    let running = HostKnot::start(config).await.unwrap();
    let base = format!("http://{}", running.admin_addr());
    let client = Client::builder()
        .redirect(Policy::none())
        .cookie_store(true)
        .build()
        .unwrap();
    client
        .post(format!("{base}/setup"))
        .form(&[
            ("token", running.bootstrap_token().unwrap().as_str()),
            ("password", "correct horse battery staple"),
            ("acme_email", "operator@example.com"),
        ])
        .send()
        .await
        .unwrap();
    let csrf = hidden_value(
        &client
            .get(format!("{base}/providers/cloudflare"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "csrf",
    );
    client
        .post(format!("{base}/providers/cloudflare/configure"))
        .form(&[
            ("csrf", csrf.as_str()),
            ("client_id", "client"),
            ("client_secret", "secret"),
            ("scopes", "zone.read dns.write offline_access"),
        ])
        .send()
        .await
        .unwrap();
    let connect = client
        .get(format!("{base}/providers/cloudflare/connect?csrf={csrf}"))
        .send()
        .await
        .unwrap();
    let authorization = Url::parse(connect.headers()["location"].to_str().unwrap()).unwrap();
    let query: HashMap<_, _> = authorization.query_pairs().into_owned().collect();
    assert_eq!(
        client
            .get(format!(
                "{base}/oauth/cloudflare/callback?code=ok&state={}",
                query["state"]
            ))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::SEE_OTHER
    );

    clock.advance(61);
    let response = client
        .post(format!("{base}/bindings"))
        .form(&[
            ("csrf", csrf.as_str()),
            ("hostname", "broken.example.com"),
            ("upstream_scheme", "http"),
            ("upstream_port", "8080"),
            ("proxied", "true"),
            ("replace_existing", "false"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = response.text().await.unwrap();
    assert!(body.contains("400 Bad Request (invalid_request: unexpected parameter)"));

    // Tokens were preserved, and the provider page still exposes Re-authorize.
    let provider_page = client
        .get(format!("{base}/providers/cloudflare"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(provider_page.contains("<strong>Connected</strong>"));
    assert!(provider_page.contains("Re-authorize"));

    running.shutdown().await;
    fake_task.abort();
}
