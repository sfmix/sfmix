//! Bearer-token authentication shared by the REST and MCP routes.

use axum::http::HeaderMap;
use tracing::debug;

use looking_glass::identity::Identity;
use looking_glass::oidc::OidcClient;

/// Who is making a request, and the key their requests are rate-limited by.
#[derive(Clone, Debug)]
pub struct Caller {
    pub identity: Identity,
    pub rate_key: String,
}

impl Caller {
    fn anonymous(client_ip: Option<std::net::IpAddr>) -> Self {
        let rate_key = client_ip
            .map(looking_glass::ratelimit::ip_to_rate_key)
            .unwrap_or_else(|| "anonymous".to_string());
        Self { identity: Identity::anonymous(), rate_key }
    }
}

/// Extract Bearer token from Authorization header.
fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("Authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
}

/// Client IP from X-Forwarded-For (first hop) or X-Real-IP, for rate limiting.
fn extract_client_ip(headers: &HeaderMap) -> Option<std::net::IpAddr> {
    headers
        .get("X-Forwarded-For")
        .or_else(|| headers.get("X-Real-IP"))
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .and_then(|s| s.trim().parse().ok())
}

/// Resolve the caller from HTTP headers: a valid OIDC Bearer token yields an
/// authenticated identity keyed by email, anything else is anonymous keyed by
/// client IP.
pub async fn resolve_caller(
    headers: &HeaderMap,
    oidc_client: &Option<OidcClient>,
    group_prefix: &str,
    frontend: &str,
) -> Caller {
    let client_ip = extract_client_ip(headers);
    let (Some(oidc), Some(token)) = (oidc_client, extract_bearer_token(headers)) else {
        let caller = Caller::anonymous(client_ip);
        debug!(rate_key = %caller.rate_key, "{frontend}: anonymous request");
        return caller;
    };
    match oidc.verify_id_token(token).await {
        Ok(claims) => {
            debug!(email = %claims.email, groups = ?claims.groups, "{frontend}: authenticated via Bearer token");
            Caller {
                rate_key: claims.email.clone(),
                identity: Identity::from_oidc_claims(claims.email, claims.groups, group_prefix),
            }
        }
        Err(e) => {
            debug!(error = %e, "{frontend}: Bearer token verification failed");
            Caller::anonymous(client_ip)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(*k, v.parse().unwrap());
        }
        h
    }

    #[test]
    fn bearer_token_requires_scheme() {
        assert_eq!(extract_bearer_token(&headers(&[("Authorization", "Bearer abc")])), Some("abc"));
        assert_eq!(extract_bearer_token(&headers(&[("Authorization", "Basic abc")])), None);
        assert_eq!(extract_bearer_token(&headers(&[])), None);
    }

    #[test]
    fn client_ip_prefers_first_forwarded_hop() {
        let h = headers(&[("X-Forwarded-For", "192.0.2.1, 10.0.0.1"), ("X-Real-IP", "198.51.100.7")]);
        assert_eq!(extract_client_ip(&h), Some("192.0.2.1".parse().unwrap()));
        let h = headers(&[("X-Real-IP", "2001:db8::1")]);
        assert_eq!(extract_client_ip(&h), Some("2001:db8::1".parse().unwrap()));
        assert_eq!(extract_client_ip(&headers(&[("X-Forwarded-For", "junk")])), None);
    }

    #[tokio::test]
    async fn without_oidc_everyone_is_anonymous_by_ip() {
        let h = headers(&[("Authorization", "Bearer abc"), ("X-Real-IP", "192.0.2.1")]);
        let caller = resolve_caller(&h, &None, "as", "test").await;
        assert!(!caller.identity.authenticated);
        assert_eq!(caller.rate_key, looking_glass::ratelimit::ip_to_rate_key("192.0.2.1".parse().unwrap()));
        let caller = resolve_caller(&headers(&[]), &None, "as", "test").await;
        assert_eq!(caller.rate_key, "anonymous");
    }
}
