use std::{collections::HashMap, sync::Arc};

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use reqwest::{Client, RequestBuilder, Response, StatusCode};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use url::Url;

use crate::{
    provider::{DnsError, DnsIntent, DnsPlan, DnsProvider, DnsReceipt, DnsRecord},
    store::{CloudflareConfiguration, Store},
};

#[derive(Clone, Debug)]
pub struct CloudflareEndpoints {
    pub authorization: Url,
    pub token: Url,
    pub api: Url,
}

impl Default for CloudflareEndpoints {
    fn default() -> Self {
        Self {
            authorization: Url::parse("https://dash.cloudflare.com/oauth2/auth")
                .expect("valid Cloudflare authorization URL"),
            token: Url::parse("https://dash.cloudflare.com/oauth2/token")
                .expect("valid Cloudflare token URL"),
            api: Url::parse("https://api.cloudflare.com/client/v4/")
                .expect("valid Cloudflare API URL"),
        }
    }
}

#[derive(Clone)]
pub struct Cloudflare {
    store: Store,
    endpoints: CloudflareEndpoints,
    client: Client,
    callback_url: Url,
    refresh_lock: Arc<tokio::sync::Mutex<()>>,
}

impl Cloudflare {
    pub fn new(store: Store, endpoints: CloudflareEndpoints, callback_url: Url) -> Result<Self> {
        Ok(Self {
            store,
            endpoints,
            client: Client::builder()
                .user_agent(concat!("hostknot/", env!("CARGO_PKG_VERSION")))
                .timeout(std::time::Duration::from_secs(30))
                .redirect(reqwest::redirect::Policy::none())
                .build()?,
            callback_url,
            refresh_lock: Arc::new(tokio::sync::Mutex::new(())),
        })
    }

    pub fn callback_url(&self) -> &Url {
        &self.callback_url
    }

    pub fn configured(&self) -> bool {
        self.store
            .cloudflare_configuration()
            .ok()
            .flatten()
            .is_some()
    }

    pub fn connected(&self) -> bool {
        self.store.cloudflare_connected().unwrap_or(false)
    }

    pub fn configure(&self, client_id: &str, client_secret: &str, scopes: &str) -> Result<()> {
        if client_id.trim().is_empty() || client_secret.trim().is_empty() {
            bail!("Cloudflare client ID and secret are required");
        }
        let scopes = normalize_scopes(scopes)?;
        self.store
            .configure_cloudflare(client_id.trim(), client_secret, &scopes)?;
        self.store
            .record_event("provider", "Cloudflare OAuth client configured")?;
        Ok(())
    }

    pub fn authorization_url(&self, session: &str) -> Result<Url> {
        let CloudflareConfiguration {
            client_id, scopes, ..
        } = self
            .store
            .cloudflare_configuration()?
            .context("Cloudflare is not configured")?;
        let attempt = self.store.create_oauth_attempt("cloudflare", session)?;
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(attempt.code_verifier.as_bytes()));
        let mut url = self.endpoints.authorization.clone();
        url.query_pairs_mut()
            .append_pair("client_id", &client_id)
            .append_pair("redirect_uri", self.callback_url.as_str())
            .append_pair("response_type", "code")
            .append_pair("scope", &scopes)
            .append_pair("state", &attempt.state)
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256");
        Ok(url)
    }

    pub async fn complete_authorization(
        &self,
        code: &str,
        state: &str,
        session: &str,
    ) -> Result<()> {
        if code.is_empty() || state.is_empty() {
            bail!("Cloudflare returned an incomplete authorization response");
        }
        let attempt = self
            .store
            .consume_oauth_attempt("cloudflare", state, session)?
            .context("invalid or expired OAuth state")?;
        let config = self
            .store
            .cloudflare_configuration()?
            .context("Cloudflare is not configured")?;
        let form = HashMap::from([
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", self.callback_url.as_str()),
            ("code_verifier", attempt.code_verifier.as_str()),
        ]);
        let response = self
            .client
            .post(self.endpoints.token.clone())
            .basic_auth(&config.client_id, Some(&config.client_secret))
            .form(&form)
            .send()
            .await
            .context("exchange Cloudflare authorization code")?;
        let status = response.status();
        let body = response.text().await?;
        if !status.is_success() {
            let (_, detail) = parse_oauth_error(status, &body);
            tracing::warn!(%status, body = truncate_body(&body), "Cloudflare token exchange failed");
            bail!("Cloudflare token exchange failed with {detail}");
        }
        let token: TokenResponse =
            serde_json::from_str(&body).context("decode Cloudflare token response")?;
        // Verify what was actually granted before reporting "connected":
        // a declined DNS Write scope or a missing refresh token would only
        // surface much later as an opaque failure.
        let granted = token.scope.as_deref().unwrap_or(&config.scopes);
        for required in ["zone.read", "dns.write"] {
            if !granted.split_whitespace().any(|scope| scope == required) {
                bail!(
                    "Cloudflare granted scopes '{granted}' but '{required}' is required; \
                     re-authorize and accept all requested permissions"
                );
            }
        }
        if token.refresh_token.is_none() {
            bail!(
                "Cloudflare did not return a refresh token; the connection would stop working \
                 when the access token expires. Ensure offline_access is granted."
            );
        }
        // Existing bindings' records live in specific zones. Connecting an
        // account that cannot reach them would strand those records: unbind
        // could never remove them or restore what they replaced.
        let required = self.store.provider_zone_ids()?;
        if !required.is_empty() {
            let reachable = self
                .zones(&token.access_token)
                .await
                .context("list zones for the newly authorized account")?;
            let missing = required
                .iter()
                .filter(|zone| !reachable.iter().any(|candidate| &candidate.id == *zone))
                .count();
            if missing > 0 {
                bail!(
                    "this Cloudflare account cannot manage {missing} zone(s) used by existing \
                     bindings. Authorize the account that owns them, or remove those bindings \
                     first."
                );
            }
        }
        self.store.save_cloudflare_tokens(
            &token.access_token,
            token.refresh_token.as_deref(),
            token.expires_in,
            granted,
        )?;
        self.store
            .record_event("provider", "Cloudflare account connected")?;
        Ok(())
    }

    pub async fn disconnect(&self) -> Result<()> {
        // Best-effort token revocation at Cloudflare (RFC 7009 endpoint next
        // to the token endpoint); local disconnect proceeds regardless.
        if let Some(tokens) = self.store.cloudflare_tokens()?
            && let Some(config) = self.store.cloudflare_configuration()?
        {
            let mut revoke_url = self.endpoints.token.clone();
            let revoke_path = revoke_url.path().replace("/token", "/revoke");
            revoke_url.set_path(&revoke_path);
            for token in
                std::iter::once(tokens.access_token.as_str()).chain(tokens.refresh_token.as_deref())
            {
                if let Err(error) = self
                    .client
                    .post(revoke_url.clone())
                    .basic_auth(&config.client_id, Some(&config.client_secret))
                    .form(&[("token", token)])
                    .send()
                    .await
                {
                    tracing::warn!(%error, "Cloudflare token revocation failed; disconnecting locally anyway");
                }
            }
        }
        self.store.disconnect_cloudflare()?;
        self.store
            .record_event("provider", "Cloudflare account disconnected")?;
        Ok(())
    }

    pub fn cancel_authorization(&self, state: &str, session: &str) -> Result<()> {
        self.store
            .consume_oauth_attempt("cloudflare", state, session)?
            .context("invalid or expired OAuth state")?;
        Ok(())
    }

    async fn access_token(&self) -> Result<String> {
        let now = self.store.clock().now();
        let current = self
            .store
            .cloudflare_tokens()?
            .ok_or(DnsError::AuthorizationRequired)?;
        if current.expires_at > now + 30 {
            return Ok(current.access_token);
        }

        let _guard = self.refresh_lock.lock().await;
        let now = self.store.clock().now();
        let current = self
            .store
            .cloudflare_tokens()?
            .ok_or(DnsError::AuthorizationRequired)?;
        if current.expires_at > now + 30 {
            return Ok(current.access_token);
        }
        let refresh_token = current
            .refresh_token
            .as_deref()
            .ok_or(DnsError::AuthorizationRequired)?;
        let config = self
            .store
            .cloudflare_configuration()?
            .context("Cloudflare is not configured")?;
        let response = self
            .client
            .post(self.endpoints.token.clone())
            .basic_auth(&config.client_id, Some(&config.client_secret))
            .form(&[
                ("grant_type", "refresh_token"),
                ("refresh_token", refresh_token),
            ])
            .send()
            .await
            .context("refresh Cloudflare access token")?;
        let status = response.status();
        let body = response.text().await?;
        if !status.is_success() {
            let (oauth_error, detail) = parse_oauth_error(status, &body);
            tracing::warn!(%status, body = truncate_body(&body), "Cloudflare token refresh failed");
            if refresh_requires_reauthorization(status, oauth_error.as_deref()) {
                if self.store.clear_invalid_cloudflare_tokens(refresh_token)? {
                    self.store.record_event(
                        "provider",
                        &format!(
                            "Cloudflare token refresh rejected ({detail}); re-authorization required"
                        ),
                    )?;
                }
                return Err(DnsError::AuthorizationRequired.into());
            }
            bail!("Cloudflare token refresh failed with {detail}");
        }
        let token: TokenResponse =
            serde_json::from_str(&body).context("decode Cloudflare refresh response")?;
        let stored = self.store.replace_refreshed_cloudflare_tokens(
            refresh_token,
            &token.access_token,
            token.refresh_token.as_deref().unwrap_or(refresh_token),
            token.expires_in,
            token.scope.as_deref().unwrap_or(&current.scopes),
        )?;
        if !stored {
            // The operator disconnected or connected another account while
            // this refresh was in flight; the newer state stands.
            return Err(DnsError::AuthorizationRequired.into());
        }
        self.store
            .record_event("provider", "Cloudflare access token refreshed")?;
        Ok(token.access_token)
    }

    async fn zones(&self, access_token: &str) -> Result<Vec<Zone>> {
        let mut zones = Vec::new();
        let mut page = 1_u32;
        loop {
            let mut url = self.endpoints.api.join("zones")?;
            url.query_pairs_mut()
                .append_pair("status", "active")
                .append_pair("per_page", "50")
                .append_pair("page", &page.to_string());
            let envelope: Envelope<Vec<Zone>> = self.get(access_token, url).await?;
            zones.extend(envelope.result);
            let total_pages = envelope
                .result_info
                .as_ref()
                .and_then(|info| info.total_pages)
                .unwrap_or(1);
            if page >= total_pages {
                break;
            }
            page += 1;
        }
        Ok(zones)
    }

    async fn records(
        &self,
        access_token: &str,
        zone_id: &str,
        hostname: &str,
    ) -> Result<Vec<DnsRecord>> {
        let mut records = Vec::new();
        let mut page = 1_u32;
        loop {
            let mut url = self
                .endpoints
                .api
                .join(&format!("zones/{zone_id}/dns_records"))?;
            url.query_pairs_mut()
                .append_pair("name", hostname)
                .append_pair("per_page", "100")
                .append_pair("page", &page.to_string());
            let envelope: Envelope<Vec<DnsRecord>> = self.get(access_token, url).await?;
            records.extend(envelope.result);
            let total_pages = envelope
                .result_info
                .as_ref()
                .and_then(|info| info.total_pages)
                .unwrap_or(1);
            if page >= total_pages {
                break;
            }
            page += 1;
        }
        Ok(records)
    }

    async fn create_record(
        &self,
        access_token: &str,
        zone_id: &str,
        record: &CreateRecord<'_>,
    ) -> Result<DnsRecord> {
        let url = self
            .endpoints
            .api
            .join(&format!("zones/{zone_id}/dns_records"))?;
        Ok(self
            .post::<_, Envelope<DnsRecord>>(access_token, url, record)
            .await?
            .result)
    }

    async fn delete_record(
        &self,
        access_token: &str,
        zone_id: &str,
        record_id: &str,
    ) -> Result<()> {
        let url = self
            .endpoints
            .api
            .join(&format!("zones/{zone_id}/dns_records/{record_id}"))?;
        let response = self
            .send_with_retry(|| self.client.delete(url.clone()).bearer_auth(access_token))
            .await?;
        // The envelope must be checked: Cloudflare can answer 200 with
        // success=false, and treating that as a completed delete would corrupt
        // the receipt bookkeeping.
        decode_envelope_response::<Envelope<serde_json::Value>>(response).await?;
        Ok(())
    }

    async fn update_record(
        &self,
        access_token: &str,
        zone_id: &str,
        record: &DnsRecord,
        proxied: bool,
    ) -> Result<DnsRecord> {
        let url = self
            .endpoints
            .api
            .join(&format!("zones/{zone_id}/dns_records/{}", record.id))?;
        let body = CreateRecord {
            record_type: &record.record_type,
            name: &record.name,
            content: &record.content,
            proxied,
            ttl: record.ttl,
            comment: record.comment.clone().unwrap_or_default(),
        };
        let response = self
            .send_with_retry(|| {
                self.client
                    .patch(url.clone())
                    .bearer_auth(access_token)
                    .json(&body)
            })
            .await?;
        Ok(decode_envelope_response::<Envelope<DnsRecord>>(response)
            .await?
            .result)
    }

    async fn get<T: DeserializeOwned>(&self, access_token: &str, url: Url) -> Result<T> {
        let response = self
            .send_with_retry(|| self.client.get(url.clone()).bearer_auth(access_token))
            .await?;
        decode_envelope_response(response).await
    }

    /// POSTs are sent exactly once: a retried create whose first attempt
    /// actually landed would leave an orphan DNS record outside the receipt.
    async fn post<B: Serialize + ?Sized, T: DeserializeOwned>(
        &self,
        access_token: &str,
        url: Url,
        body: &B,
    ) -> Result<T> {
        let response = self
            .client
            .post(url)
            .bearer_auth(access_token)
            .json(body)
            .send()
            .await?;
        decode_envelope_response(response).await
    }

    async fn send_with_retry(&self, build: impl Fn() -> RequestBuilder) -> Result<Response> {
        let mut delay = std::time::Duration::from_millis(100);
        for attempt in 0..4 {
            let response = build().send().await?;
            if response.status() != StatusCode::TOO_MANY_REQUESTS
                && !response.status().is_server_error()
            {
                return Ok(response);
            }
            if attempt == 3 {
                return Ok(response);
            }
            let retry_after = response
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.parse::<u64>().ok())
                .map(std::time::Duration::from_secs)
                .unwrap_or(delay);
            tokio::time::sleep(retry_after.min(std::time::Duration::from_secs(5))).await;
            delay = (delay * 2).min(std::time::Duration::from_secs(2));
        }
        unreachable!("bounded retry loop always returns")
    }

    async fn rollback_plan(&self, access_token: &str, plan: &DnsPlan) {
        let current = match self
            .records(access_token, &plan.zone_id, &plan.hostname)
            .await
        {
            Ok(current) => current,
            Err(error) => {
                tracing::error!(%error, hostname = plan.hostname, "failed to inspect DNS state for rollback");
                return;
            }
        };
        let comment = managed_comment(&plan.binding_id);
        for record in current.iter().filter(|record| {
            record.comment.as_deref() == Some(comment.as_str())
                && plan.public_ips.iter().any(|address| {
                    record_matches_target(record, &plan.hostname, *address, plan.proxied)
                })
        }) {
            if let Err(error) = self
                .delete_record(access_token, &plan.zone_id, &record.id)
                .await
            {
                tracing::error!(%error, record_id = record.id, "failed to remove a managed DNS record during rollback");
            }
        }
        let current = self
            .records(access_token, &plan.zone_id, &plan.hostname)
            .await
            .unwrap_or_default();
        for record in &plan.replaced {
            if current
                .iter()
                .any(|existing| records_match_except_id(existing, record))
            {
                continue;
            }
            let body = CreateRecord {
                record_type: &record.record_type,
                name: &record.name,
                content: &record.content,
                proxied: record.proxied,
                ttl: record.ttl,
                comment: record.comment.clone().unwrap_or_default(),
            };
            if let Err(error) = self.create_record(access_token, &plan.zone_id, &body).await {
                tracing::error!(%error, record_id = record.id, "failed to restore a DNS record during rollback");
            }
        }
    }
}

#[async_trait]
impl DnsProvider for Cloudflare {
    async fn prepare(&self, intent: &DnsIntent) -> Result<DnsPlan> {
        let access_token = self.access_token().await?;
        let zones = self.zones(&access_token).await?;
        let zone = zones
            .into_iter()
            .filter(|zone| {
                intent.hostname == zone.name
                    || intent.hostname.ends_with(&format!(".{}", zone.name))
            })
            .max_by_key(|zone| zone.name.len())
            .context("no accessible active Cloudflare zone matches this hostname")?;
        let existing = self
            .records(&access_token, &zone.id, &intent.hostname)
            .await?;
        let conflicting: Vec<_> = existing
            .into_iter()
            .filter(|record| matches!(record.record_type.as_str(), "A" | "AAAA" | "CNAME"))
            .collect();
        if !conflicting.is_empty() && !intent.replace_existing {
            return Err(DnsError::Conflict.into());
        }
        Ok(DnsPlan {
            binding_id: intent.binding_id.clone(),
            hostname: intent.hostname.clone(),
            public_ips: intent.public_ips.clone(),
            proxied: intent.proxied,
            zone_id: zone.id,
            zone_name: zone.name,
            replaced: conflicting,
        })
    }

    async fn apply(&self, plan: &DnsPlan) -> Result<DnsReceipt> {
        let access_token = self.access_token().await?;
        let current = self
            .records(&access_token, &plan.zone_id, &plan.hostname)
            .await?;
        let managed_comment = managed_comment(&plan.binding_id);
        let conflicts = current
            .iter()
            .filter(|record| matches!(record.record_type.as_str(), "A" | "AAAA" | "CNAME"))
            .collect::<Vec<_>>();
        let mut created = Vec::new();
        let mut delete_ids = Vec::new();

        // Validate the current snapshot before mutating it. Records from the
        // durable pre-image may have new IDs after a previous rollback, so
        // identity is semantic; an unrelated new record is external drift.
        for record in conflicts {
            if record.comment.as_deref() == Some(managed_comment.as_str()) {
                let is_target = plan.public_ips.iter().any(|address| {
                    record_matches_target(record, &plan.hostname, *address, plan.proxied)
                });
                if !is_target {
                    return Err(DnsError::Drift.into());
                }
                if !created.iter().any(|existing: &DnsRecord| {
                    existing.record_type == record.record_type && existing.content == record.content
                }) {
                    created.push(record.clone());
                } else {
                    delete_ids.push(record.id.clone());
                }
                continue;
            }
            if plan
                .replaced
                .iter()
                .any(|expected| records_match_except_id(record, expected))
            {
                delete_ids.push(record.id.clone());
                continue;
            }
            return Err(DnsError::Drift.into());
        }

        let mutation: Result<()> = async {
            for record_id in &delete_ids {
                self.delete_record(&access_token, &plan.zone_id, record_id)
                    .await?;
            }
            for address in &plan.public_ips {
                let record_type = if address.is_ipv4() { "A" } else { "AAAA" };
                let content = address.to_string();
                if created
                    .iter()
                    .any(|record| record.record_type == record_type && record.content == content)
                {
                    continue;
                }
                let body = CreateRecord {
                    record_type,
                    name: &plan.hostname,
                    content: &content,
                    proxied: plan.proxied,
                    ttl: 1,
                    comment: managed_comment.clone(),
                };
                created.push(
                    self.create_record(&access_token, &plan.zone_id, &body)
                        .await?,
                );
            }
            Ok(())
        }
        .await;
        if let Err(error) = mutation {
            self.rollback_plan(&access_token, plan).await;
            return Err(error);
        }
        Ok(DnsReceipt {
            zone_id: plan.zone_id.clone(),
            zone_name: plan.zone_name.clone(),
            created,
            replaced: plan.replaced.clone(),
        })
    }

    async fn set_proxy_mode(&self, receipt: &DnsReceipt, proxied: bool) -> Result<DnsReceipt> {
        let access_token = self.access_token().await?;
        let hostname = receipt
            .created
            .first()
            .map(|record| record.name.as_str())
            .context("DNS receipt contains no managed records")?;
        let current = self
            .records(&access_token, &receipt.zone_id, hostname)
            .await?;
        // Validate every managed record before changing any of them. This
        // keeps a genuine drift conflict side-effect-free.
        for managed in &receipt.created {
            let Some(current) = current.iter().find(|record| record.id == managed.id) else {
                return Err(DnsError::Drift.into());
            };
            if current.record_type != managed.record_type
                || current.name != managed.name
                || current.content != managed.content
                || current.ttl != managed.ttl
                || !comments_match(&current.comment, &managed.comment)
                || (current.proxied != managed.proxied && current.proxied != proxied)
            {
                return Err(DnsError::Drift.into());
            }
        }
        let mut updated = Vec::with_capacity(receipt.created.len());
        let mut changed_this_attempt = Vec::new();
        for managed in &receipt.created {
            let current = current
                .iter()
                .find(|record| record.id == managed.id)
                .expect("managed records were validated above");
            if current.proxied == proxied {
                updated.push(current.clone());
                continue;
            }
            match self
                .update_record(&access_token, &receipt.zone_id, current, proxied)
                .await
            {
                Ok(record) => {
                    changed_this_attempt.push((record.clone(), managed));
                    updated.push(record);
                }
                Err(error) => {
                    for (changed, original) in changed_this_attempt {
                        if let Err(rollback_error) = self
                            .update_record(
                                &access_token,
                                &receipt.zone_id,
                                &changed,
                                original.proxied,
                            )
                            .await
                        {
                            tracing::error!(%rollback_error, record_id = changed.id, "failed to roll back DNS proxy-mode update");
                        }
                    }
                    return Err(error);
                }
            }
        }
        Ok(DnsReceipt {
            zone_id: receipt.zone_id.clone(),
            zone_name: receipt.zone_name.clone(),
            created: updated,
            replaced: receipt.replaced.clone(),
        })
    }

    async fn revert(&self, receipt: &DnsReceipt) -> Result<()> {
        let access_token = self.access_token().await?;
        let hostname = receipt
            .created
            .first()
            .or_else(|| receipt.replaced.first())
            .map(|record| record.name.as_str())
            .context("DNS receipt contains no records")?;
        let current = self
            .records(&access_token, &receipt.zone_id, hostname)
            .await?;
        // Drift means a managed record was CHANGED by someone else. A record
        // that is simply absent is already reverted — our own earlier
        // deletion (double unbind, crash mid-revert) must not strand the
        // binding in a drift state.
        if current.iter().any(|record| {
            receipt.created.iter().any(|managed| {
                managed.comment.as_deref().is_some_and(|comment| {
                    !comment.is_empty() && record.comment.as_deref() == Some(comment)
                })
            }) && !receipt
                .created
                .iter()
                .any(|managed| records_match_except_id(record, managed))
        }) {
            return Err(DnsError::Drift.into());
        }
        let mut delete_ids = Vec::new();
        for managed in &receipt.created {
            match current.iter().find(|record| record.id == managed.id) {
                Some(record) if records_match_except_id(record, managed) => {
                    delete_ids.push(record.id.clone());
                }
                Some(_) => return Err(DnsError::Drift.into()),
                None => {
                    // Cloudflare may assign a new ID when a record is
                    // recreated during recovery. The binding-specific comment
                    // plus full record semantics still identifies it as ours.
                    if let Some(record) = current
                        .iter()
                        .find(|record| records_match_except_id(record, managed))
                    {
                        delete_ids.push(record.id.clone());
                    }
                }
            }
        }
        delete_ids.sort_unstable();
        delete_ids.dedup();
        for record_id in delete_ids {
            self.delete_record(&access_token, &receipt.zone_id, &record_id)
                .await?;
        }
        // Use a fresh snapshot: the old one still contains the records just
        // deleted and could falsely look like an already-restored pre-image.
        let current = self
            .records(&access_token, &receipt.zone_id, hostname)
            .await?;
        for record in &receipt.replaced {
            // Restore idempotently: an operator may already have re-created
            // the prior record by hand.
            let already_present = current.iter().any(|existing| {
                existing.record_type == record.record_type
                    && existing.name == record.name
                    && existing.content == record.content
            });
            if already_present {
                continue;
            }
            let body = CreateRecord {
                record_type: &record.record_type,
                name: &record.name,
                content: &record.content,
                proxied: record.proxied,
                ttl: record.ttl,
                comment: record.comment.clone().unwrap_or_default(),
            };
            self.create_record(&access_token, &receipt.zone_id, &body)
                .await?;
        }
        Ok(())
    }
}

fn managed_comment(binding_id: &str) -> String {
    format!("managed-by=hostknot binding={binding_id}")
}

fn record_matches_target(
    record: &DnsRecord,
    hostname: &str,
    address: std::net::IpAddr,
    proxied: bool,
) -> bool {
    record.record_type == if address.is_ipv4() { "A" } else { "AAAA" }
        && record.name == hostname
        && record.content == address.to_string()
        && record.proxied == proxied
        && record.ttl == 1
}

fn records_match_except_id(left: &DnsRecord, right: &DnsRecord) -> bool {
    left.record_type == right.record_type
        && left.name == right.name
        && left.content == right.content
        && left.proxied == right.proxied
        && left.ttl == right.ttl
        && comments_match(&left.comment, &right.comment)
}

fn comments_match(left: &Option<String>, right: &Option<String>) -> bool {
    left.as_deref().filter(|comment| !comment.is_empty())
        == right.as_deref().filter(|comment| !comment.is_empty())
}

fn normalize_scopes(scopes: &str) -> Result<String> {
    let mut scopes: Vec<_> = scopes.split_whitespace().collect();
    scopes.sort_unstable();
    scopes.dedup();
    if !scopes.contains(&"offline_access") {
        scopes.push("offline_access");
    }
    if !scopes.contains(&"zone.read") || !scopes.contains(&"dns.write") {
        bail!("Zone Read, DNS Write, and offline access scopes are required");
    }
    Ok(scopes.join(" "))
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    refresh_token: Option<String>,
    expires_in: i64,
    scope: Option<String>,
}

#[derive(Clone, Deserialize)]
struct Zone {
    id: String,
    name: String,
}

#[derive(Deserialize)]
struct Envelope<T> {
    result: T,
    result_info: Option<ResultInfo>,
}

#[derive(Deserialize)]
struct ResultInfo {
    total_pages: Option<u32>,
}

#[derive(Serialize)]
struct CreateRecord<'a> {
    #[serde(rename = "type")]
    record_type: &'a str,
    name: &'a str,
    content: &'a str,
    proxied: bool,
    ttl: u32,
    comment: String,
}

fn truncate_body(body: &str) -> String {
    const LIMIT: usize = 256;
    if body.len() <= LIMIT {
        body.to_owned()
    } else {
        let cut = body
            .char_indices()
            .take_while(|(index, _)| *index < LIMIT)
            .last()
            .map(|(index, character)| index + character.len_utf8())
            .unwrap_or(0);
        format!("{}…", &body[..cut])
    }
}

async fn decode_envelope_response<T: DeserializeOwned>(response: reqwest::Response) -> Result<T> {
    let status = response.status();
    let body = response.text().await?;
    if !status.is_success() {
        bail!(
            "Cloudflare API request failed with {status}: {}",
            truncate_body(&body)
        );
    }
    let value: serde_json::Value =
        serde_json::from_str(&body).context("decode Cloudflare API response")?;
    if value.get("success").and_then(serde_json::Value::as_bool) == Some(false) {
        let messages = value
            .get("errors")
            .and_then(serde_json::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|error| error.get("message").and_then(serde_json::Value::as_str))
            .collect::<Vec<_>>()
            .join("; ");
        bail!("Cloudflare API rejected the request: {messages}");
    }
    let decoded: T = serde_json::from_value(value).context("decode Cloudflare API response")?;
    Ok(decoded)
}

#[derive(Deserialize)]
struct OAuthErrorResponse {
    error: Option<String>,
    error_description: Option<String>,
}

fn parse_oauth_error(status: StatusCode, body: &str) -> (Option<String>, String) {
    let parsed = serde_json::from_str::<OAuthErrorResponse>(body).ok();
    let code = parsed
        .as_ref()
        .and_then(|response| response.error.as_deref())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    let description = parsed
        .as_ref()
        .and_then(|response| response.error_description.as_deref())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(truncate_body);
    let detail = match (code.as_deref(), description.as_deref()) {
        (Some(code), Some(description)) => format!("{status} ({code}: {description})"),
        (Some(code), None) => format!("{status} ({code})"),
        (None, Some(description)) => format!("{status} ({description})"),
        (None, None) => status.to_string(),
    };
    (code, detail)
}

fn refresh_requires_reauthorization(status: StatusCode, oauth_error: Option<&str>) -> bool {
    status == StatusCode::UNAUTHORIZED
        || (status == StatusCode::BAD_REQUEST
            && matches!(
                oauth_error,
                Some(
                    "invalid_grant"
                        | "invalid_client"
                        | "unauthorized_client"
                        | "unsupported_grant_type"
                        | "access_denied"
                )
            ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oauth_error_parser_extracts_code_and_description() {
        let (code, detail) = parse_oauth_error(
            StatusCode::BAD_REQUEST,
            r#"{"error":"invalid_grant","error_description":"refresh token expired"}"#,
        );
        assert_eq!(code.as_deref(), Some("invalid_grant"));
        assert_eq!(
            detail,
            "400 Bad Request (invalid_grant: refresh token expired)"
        );

        let (code, detail) = parse_oauth_error(
            StatusCode::BAD_REQUEST,
            r#"{"error":"unauthorized_client"}"#,
        );
        assert_eq!(code.as_deref(), Some("unauthorized_client"));
        assert_eq!(detail, "400 Bad Request (unauthorized_client)");

        let (code, detail) = parse_oauth_error(StatusCode::FORBIDDEN, "<html>challenge</html>");
        assert_eq!(code, None);
        assert_eq!(detail, "403 Forbidden");
    }

    #[test]
    fn terminal_refresh_errors_require_reauthorization_only_when_appropriate() {
        assert!(refresh_requires_reauthorization(
            StatusCode::BAD_REQUEST,
            Some("invalid_grant")
        ));
        assert!(refresh_requires_reauthorization(
            StatusCode::BAD_REQUEST,
            Some("unauthorized_client")
        ));
        assert!(refresh_requires_reauthorization(
            StatusCode::BAD_REQUEST,
            Some("invalid_client")
        ));
        assert!(refresh_requires_reauthorization(
            StatusCode::UNAUTHORIZED,
            None
        ));
        assert!(!refresh_requires_reauthorization(
            StatusCode::BAD_REQUEST,
            Some("invalid_request")
        ));
        assert!(!refresh_requires_reauthorization(
            StatusCode::BAD_REQUEST,
            None
        ));
        assert!(!refresh_requires_reauthorization(
            StatusCode::FORBIDDEN,
            None
        ));
        assert!(!refresh_requires_reauthorization(
            StatusCode::INTERNAL_SERVER_ERROR,
            None
        ));
    }
}
