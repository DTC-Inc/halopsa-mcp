//! The operator's side: registering an organization (one Halo instance), pausing and resuming it. Run from the server binary's
//! `org` commands, by whoever deploys it; nothing a request reaches calls these.
//!
//! An organization is accepted only when:
//! - its URL is a plain `https://host[:port]` the egress guard allows (no path, user name, private or metadata address);
//! - its host is hosted Halo (`*.halopsa.com`), or the operator named it on purpose: a custom domain of hosted Halo, which always
//!   comes with its tenant (`approve_custom_domain`), or an on-premise host with no tenant (`approve_on_premise`);
//! - its scope isn't `all` (the narrowest scope that works is asked for);
//! - Halo REFUSES the `client_credentials` grant for its application: an application that can sign in as itself, with no person,
//!   isn't the per-person sign-in this server is for, so the org is refused until that grant is switched off.
//!
//! The client secret goes to the key store under a name; the database holds the name.
use anyhow::{bail, Context, Result};
use hmcp_oauth::{Provider, RefreshError, TokenAuth};
use hmcp_platform::audit::{self, ActorKind, Event};
use hmcp_platform::egress::Egress;
use hmcp_platform::keys::Keys;
use hmcp_platform::scope::{self, Scope};
use serde_json::json;
use sqlx::PgPool;
use url::Url;
use uuid::Uuid;

pub struct NewOrg {
    pub slug: String,
    pub name: String,
    pub base_url: String,
    /// Hosted Halo only (including a custom domain of it).
    pub tenant: String,
    pub client_id: String,
    pub scope: String,
    pub approve_on_premise: bool,
    /// The host is not `*.halopsa.com` but is a custom domain of hosted Halo (it needs the tenant).
    pub approve_custom_domain: bool,
}

/// How an organization's Halo is hosted; recorded on its row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hosting {
    /// A name under halopsa.com.
    Hosted,
    /// Hosted Halo reached through the customer's own domain: the tenant says which instance.
    CustomDomain,
    /// Run by the customer, no tenant.
    OnPremise,
}

impl Hosting {
    pub fn as_str(self) -> &'static str {
        match self {
            Hosting::Hosted => "hosted",
            Hosting::CustomDomain => "custom_domain",
            Hosting::OnPremise => "on_premise",
        }
    }
}

/// Decides how the host is hosted, or why the operator's flags don't allow it.
pub fn classify_hosting(base: &str, o: &NewOrg) -> Result<Hosting> {
    if is_hosted(base) {
        if o.approve_custom_domain {
            bail!("{base} is already hosted Halo (*.halopsa.com); --approve-custom-domain is for a custom domain");
        }
        return Ok(Hosting::Hosted);
    }
    if !o.tenant.is_empty() {
        if !o.approve_custom_domain {
            bail!("{base} isn't *.halopsa.com but the organization has a tenant; if it is a custom domain of hosted Halo, name it on purpose with --approve-custom-domain");
        }
        return Ok(Hosting::CustomDomain);
    }
    if o.approve_custom_domain {
        bail!("a custom domain of hosted Halo needs its tenant (--tenant)");
    }
    if !o.approve_on_premise {
        bail!("{base} isn't hosted Halo (*.halopsa.com); name it as an on-premise host on purpose with --approve-on-premise");
    }
    Ok(Hosting::OnPremise)
}

pub const DEFAULT_SCOPE: &str = "read:tickets read:agents offline_access";

/// `https://host[:port]`, lower case, nothing after it.
pub fn normalize_base_url(raw: &str) -> Result<String> {
    let u = Url::parse(raw.trim()).context("the Halo address isn't a URL")?;
    Egress::for_build()
        .check_url(&u)
        .map_err(|e| anyhow::anyhow!("the Halo address is refused: {e}"))?;
    if !matches!(u.path(), "" | "/") || u.query().is_some() || u.fragment().is_some() {
        bail!("give the Halo address without a path, like https://example.halopsa.com");
    }
    let host = u
        .host_str()
        .context("the Halo address has no host")?
        .to_ascii_lowercase();
    Ok(match u.port() {
        Some(p) => format!("{}://{host}:{p}", u.scheme()),
        None => format!("{}://{host}", u.scheme()),
    })
}

/// Hosted Halo: a name under halopsa.com.
pub fn is_hosted(base_url: &str) -> bool {
    Url::parse(base_url)
        .ok()
        .and_then(|u| {
            u.host_str()
                .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
        })
        .is_some_and(|h| h.ends_with(".halopsa.com"))
}

pub fn secret_name(slug: &str) -> String {
    format!("halo-client-{slug}")
}

fn valid_slug(s: &str) -> bool {
    (3..=40).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !s.starts_with('-')
        && !s.ends_with('-')
}

/// Registers an organization. Returns its id.
pub async fn add(
    db: &PgPool,
    keys: &dyn Keys,
    http: &reqwest::Client,
    o: &NewOrg,
    secret: &str,
) -> Result<Uuid> {
    if !valid_slug(&o.slug) {
        bail!("the slug is 3 to 40 lower-case letters, digits and hyphens, not starting or ending with a hyphen");
    }
    if o.name.trim().is_empty() || o.client_id.trim().is_empty() || secret.is_empty() {
        bail!("name, client id and client secret are required");
    }
    if hmcp_oauth::split_scopes(&o.scope)
        .iter()
        .any(|s| s == "all")
    {
        bail!("the scope `all` is refused: ask for the narrowest scopes that work");
    }
    let base = normalize_base_url(&o.base_url)?;
    let hosting = classify_hosting(&base, o)?;

    // The client-credentials probe: refuse the org when Halo would hand this application a token with no person behind it.
    let token_url = if o.tenant.is_empty() {
        format!("{base}/auth/token")
    } else {
        format!(
            "{base}/auth/token?tenant={}",
            url::form_urlencoded::byte_serialize(o.tenant.as_bytes()).collect::<String>()
        )
    };
    let probe = Provider {
        slug: "halo".into(),
        client_id: o.client_id.clone(),
        client_secret: Some(zeroize::Zeroizing::new(secret.to_string())),
        authorize_url: format!("{base}/auth/authorize"),
        token_url,
        revoke_url: None,
        scopes: vec![],
        uses_pkce: true,
        token_auth: TokenAuth::Post,
        extra_authorize_params: vec![],
    };
    match hmcp_oauth::token_request(http, &probe, &[("grant_type", "client_credentials")]).await {
        Ok(_) => bail!("Halo grants client credentials to this application, which signs in as itself with no person behind it; switch that grant off in Halo (the application must be Authorisation Code only), then add the organization again"),
        // Only "this grant isn't allowed for this application" proves the grant is off. A bad client id or secret is refused
        // too, and says nothing about the grant, so it stops here: the secret has to be right for the probe to mean anything.
        Err(RefreshError::Refused(m)) if grant_is_off(&m) => {}
        Err(RefreshError::Refused(m)) => bail!("Halo refused the check for client credentials, but not because the grant is off ({m}); check the client id and secret, then add the organization again"),
        Err(RefreshError::Transient(m)) => bail!("Halo couldn't be asked whether the application grants client credentials ({m}); the organization is not added"),
    }

    // The row first, so a slug that already exists fails here, before anything touches the key store: the secret's name comes
    // from the slug, and writing it first would replace the live organization's secret.
    let name = secret_name(&o.slug);
    let mut tx = scope::begin(db, Scope::System).await?;
    let id: Uuid = sqlx::query_scalar("insert into hmcp.org (slug, name, halo_base_url, halo_tenant, halo_client_id, halo_secret_ref, halo_scope, hosting) values ($1, $2, $3, $4, $5, $6, $7, $8) returning id")
        .bind(&o.slug).bind(o.name.trim()).bind(&base).bind(&o.tenant).bind(o.client_id.trim()).bind(&name).bind(&o.scope).bind(hosting.as_str())
        .fetch_one(&mut *tx).await.context("registering the organization (is the slug or the Halo address already registered?)")?;
    audit::record_in(&mut tx, Event { org: Some(id), actor: "operator", actor_kind: ActorKind::System, action: "org.add", target: Some(&o.slug), detail: json!({"halo_host": Url::parse(&base).ok().and_then(|u| u.host_str().map(str::to_string)), "hosting": hosting.as_str()}), request_id: None }).await?;
    keys.set_secret(&name, secret)
        .await
        .context("storing the client secret in the key store")?;
    tx.commit().await?;
    Ok(id)
}

/// The token endpoint's refusal means "this application may not use this grant" (not "this client is wrong").
fn grant_is_off(refusal: &str) -> bool {
    refusal.contains("(unauthorized_client)") || refusal.contains("unsupported_grant_type")
}

pub async fn set_state(db: &PgPool, slug: &str, state: &str) -> Result<Uuid> {
    let mut tx = scope::begin(db, Scope::System).await?;
    let id: Option<Uuid> =
        sqlx::query_scalar("update hmcp.org set state = $2 where slug = $1 returning id")
            .bind(slug)
            .bind(state)
            .fetch_optional(&mut *tx)
            .await?;
    let id = id.with_context(|| format!("no organization {slug:?}"))?;
    audit::record_in(
        &mut tx,
        Event {
            org: Some(id),
            actor: "operator",
            actor_kind: ActorKind::System,
            action: if state == "paused" {
                "org.pause"
            } else {
                "org.resume"
            },
            target: Some(slug),
            detail: json!({}),
            request_id: None,
        },
    )
    .await?;
    tx.commit().await?;
    Ok(id)
}

pub async fn list(db: &PgPool) -> Result<Vec<(String, String, String, String)>> {
    let mut tx = scope::begin(db, Scope::System).await?;
    let r =
        sqlx::query_as("select slug, name, halo_base_url, state from hmcp.org order by created_at")
            .fetch_all(&mut *tx)
            .await?;
    tx.commit().await?;
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_halo_address_is_normalized_and_screened() {
        assert_eq!(
            normalize_base_url("https://Acme.HaloPSA.com/").unwrap(),
            "https://acme.halopsa.com"
        );
        assert_eq!(
            normalize_base_url("https://halo.corp.example:8443").unwrap(),
            "https://halo.corp.example:8443"
        );
        for bad in [
            "http://acme.halopsa.com",
            "https://acme.halopsa.com/api",
            "https://u:p@acme.halopsa.com",
            "https://10.0.0.5",
            "https://169.254.169.254",
            "https://halo.internal",
            "https://acme.halopsa.com/?x=1",
            "ftp://acme.halopsa.com",
            "acme.halopsa.com",
        ] {
            assert!(normalize_base_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn hosted_means_a_name_under_halopsa_dot_com() {
        assert!(is_hosted("https://acme.halopsa.com"));
        assert!(!is_hosted("https://halopsa.com.evil.example"));
        assert!(!is_hosted("https://evil-halopsa.com"));
        assert!(!is_hosted("https://halo.corp.example"));
    }

    #[test]
    fn hosting_is_told_apart_and_needs_the_operators_flag() {
        let org = |tenant: &str, custom: bool, onprem: bool| NewOrg {
            slug: "x".into(),
            name: "x".into(),
            base_url: String::new(),
            tenant: tenant.into(),
            client_id: "c".into(),
            scope: DEFAULT_SCOPE.into(),
            approve_on_premise: onprem,
            approve_custom_domain: custom,
        };
        let h = |base: &str, o: &NewOrg| classify_hosting(base, o).map(Hosting::as_str);
        assert_eq!(
            h("https://acme.halopsa.com", &org("acme", false, false)).unwrap(),
            "hosted"
        );
        // A custom domain of hosted Halo: allowed only with its tenant and the flag; recorded as a custom domain.
        assert_eq!(
            h("https://psa.example.com", &org("tenant1", true, false)).unwrap(),
            "custom_domain"
        );
        assert!(
            h("https://psa.example.com", &org("tenant1", false, false)).is_err(),
            "no flag"
        );
        assert!(
            h("https://psa.example.com", &org("", true, false)).is_err(),
            "a custom domain needs its tenant"
        );
        assert!(
            h("https://acme.halopsa.com", &org("acme", true, false)).is_err(),
            "already hosted"
        );
        // On-premise: no tenant, flagged.
        assert_eq!(
            h("https://halo.corp.example", &org("", false, true)).unwrap(),
            "on_premise"
        );
        assert!(h("https://halo.corp.example", &org("", false, false)).is_err());
    }

    #[test]
    fn only_a_refused_grant_counts_as_the_grant_being_off() {
        assert!(grant_is_off(
            "the vendor doesn't allow this application to use that grant (unauthorized_client)"
        ));
        assert!(grant_is_off(
            "the vendor refused the request (HTTP 400, unsupported_grant_type)"
        ));
        assert!(!grant_is_off(
            "the vendor rejected DTC's app registration (invalid_client)"
        ));
        assert!(!grant_is_off("the vendor refused the request (HTTP 401)"));
    }

    #[test]
    fn slugs_are_plain() {
        for ok in ["acme", "dtc-prod", "a1b"] {
            assert!(valid_slug(ok), "{ok}");
        }
        for bad in ["ab", "-acme", "acme-", "Acme", "a/b", "a b", "", "a.b"] {
            assert!(!valid_slug(bad), "{bad}");
        }
    }
}
