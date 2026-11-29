use std::collections::HashSet;
use serde::{Deserialize, Serialize};

/// Represents the identity of a looking glass user.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Identity {
    /// Whether the user is authenticated
    pub authenticated: bool,
    /// Email address (if authenticated)
    pub email: Option<String>,
    /// ASNs the user administers (extracted from group claims like "as64500")
    pub asns: HashSet<u32>,
    /// Raw group memberships from OIDC
    pub groups: HashSet<String>,
}

impl Identity {
    /// Anonymous/unauthenticated identity.
    pub fn anonymous() -> Self {
        Self {
            authenticated: false,
            email: None,
            asns: HashSet::new(),
            groups: HashSet::new(),
        }
    }

    /// Whether this identity has the admin group membership.
    pub fn is_admin(&self, admin_group: &str) -> bool {
        self.groups.contains(admin_group)
    }

    /// Whether this identity administers the given ASN.
    pub fn has_asn(&self, asn: u32) -> bool {
        self.asns.contains(&asn)
    }

    /// Whether this identity may see data scoped to `asn`: it must be
    /// authenticated and either an admin or an administrator of that ASN.
    pub fn may_access_asn(&self, asn: u32, admin_group: &str) -> bool {
        self.authenticated && (self.is_admin(admin_group) || self.has_asn(asn))
    }

    /// Build an authenticated identity from OIDC claims.
    pub fn from_oidc_claims(
        email: String,
        groups: Vec<String>,
        group_prefix: &str,
    ) -> Self {
        let mut asns = HashSet::new();
        for group in &groups {
            if let Some(asn_str) = group.strip_prefix(group_prefix) {
                if let Ok(asn) = asn_str.parse::<u32>() {
                    asns.insert(asn);
                }
            }
        }

        Self {
            authenticated: true,
            email: Some(email),
            asns,
            groups: groups.into_iter().collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn may_access_asn_requires_authentication_and_ownership_or_admin() {
        let owner = Identity::from_oidc_claims("a@example.net".into(), vec!["as64496".into()], "as");
        assert!(owner.may_access_asn(64496, "admins"));
        assert!(!owner.may_access_asn(64497, "admins"));

        let admin = Identity::from_oidc_claims("b@example.net".into(), vec!["admins".into()], "as");
        assert!(admin.may_access_asn(64497, "admins"));

        // Group claims alone never grant access without authentication.
        let mut unauth = owner.clone();
        unauth.authenticated = false;
        unauth.groups.insert("admins".into());
        assert!(!unauth.may_access_asn(64496, "admins"));
        assert!(!Identity::anonymous().may_access_asn(64496, "admins"));
    }
}
