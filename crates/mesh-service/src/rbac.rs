//! Enterprise Control-Plane IAM: RFC 7519 OIDC/JWT Verifier + 4-Role Split-Duty RBAC.
//!
//! Enforces strict Separation of Duties required by SOC 2 Type II, ISO 27001, HIPAA, and OCC:
//! - **`Operator`**: Day-2 infrastructure ops (`rotate-fhe`, `rotate-certs`, `fence-advance`,
//!   `backup`, `device-revoke/enroll`). **DENIED** analyst clean-room queries and DP policy edits.
//! - **`PrivacyOfficer`**: Governance & IRB/DP caps (`set-dp-policy`, `reset-dp-budget`, audit).
//!   **DENIED** key rotations, backups, and raw query execution.
//! - **`Analyst`**: Execute approved encrypted analytics (`dp-fedavg`, `ridge`, `crosstab`, `pasta`).
//!   **DENIED** key rotations, backups, device revocations, and DP budget changes.
//! - **`ReadOnlyAuditor`**: Read health, Prometheus metrics, and signed Hybrid PQ receipts.
//!   **DENIED** all mutating or query-spending actions.
//!
//! Supports standard OIDC JWTs signed with `EdDSA` (`Ed25519`) or `HS256` (HMAC-SHA256) with
//! strict `iss`, `aud`, `exp`, and `nbf` verification, plus optional fallback to mapped static
//! enterprise tokens for air-gapped deployments.

use anyhow::{Context, Result};
use base64::Engine;
use ed25519_dalek::{Signature as EdSignature, Signer, SigningKey, Verifier, VerifyingKey};
use mesh_proto::now_unix_ms;
use ring::hmac;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum ControlPlaneRole {
    Operator,
    PrivacyOfficer,
    Analyst,
    ReadOnlyAuditor,
}

impl ControlPlaneRole {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Operator => "Operator",
            Self::PrivacyOfficer => "PrivacyOfficer",
            Self::Analyst => "Analyst",
            Self::ReadOnlyAuditor => "ReadOnlyAuditor",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "operator" | "sre" | "infra_operator" => Some(Self::Operator),
            "privacyofficer" | "privacy_officer" | "dpo" | "irb" => Some(Self::PrivacyOfficer),
            "analyst" | "researcher" | "data_scientist" => Some(Self::Analyst),
            "readonlyauditor" | "read_only_auditor" | "auditor" => Some(Self::ReadOnlyAuditor),
            _ => None,
        }
    }
}

/// Fine-grained action categories enforced across REST, mTLS control plane, and Web UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlPlaneAction {
    /// Read health, Prometheus metrics, process topology, and signed Hybrid PQ receipts.
    ReadAuditAndHealth,
    /// Execute privacy-budgeted clean-room or GWAS queries (`dp-fedavg`, `ridge`, `crosstab`, `pasta`).
    ExecuteCleanRoomQuery,
    /// Mutate DP epsilon / max-studies / k-anonymity governance policies.
    ConfigurePrivacyPolicy,
    /// Execute Day-2 infrastructure ops (`rotate-fhe`, `rotate-certs`, `fence-advance`, `backup`, `revoke-device`).
    OperateInfrastructure,
}

impl ControlPlaneRole {
    /// Strict least-privilege separation-of-duties matrix.
    pub fn permits(&self, action: ControlPlaneAction) -> bool {
        match (self, action) {
            // Every authenticated role may inspect non-sensitive health & audit receipts
            (_, ControlPlaneAction::ReadAuditAndHealth) => true,
            (Self::Operator, ControlPlaneAction::OperateInfrastructure) => true,
            (Self::PrivacyOfficer, ControlPlaneAction::ConfigurePrivacyPolicy) => true,
            (Self::Analyst, ControlPlaneAction::ExecuteCleanRoomQuery) => true,
            _ => false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwtHeader {
    pub alg: String,
    #[serde(default)]
    pub kid: Option<String>,
    #[serde(default)]
    pub typ: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OidcClaims {
    pub sub: String,
    pub iss: String,
    pub aud: String,
    pub exp: u64,
    #[serde(default)]
    pub nbf: u64,
    #[serde(default)]
    pub iat: u64,
    /// Primary Sovereign RBAC role claim (`Operator`, `PrivacyOfficer`, `Analyst`, `ReadOnlyAuditor`).
    pub smesh_role: String,
    #[serde(default)]
    pub tenant_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthenticatedPrincipal {
    pub subject: String,
    pub issuer: String,
    pub role: ControlPlaneRole,
    pub tenant_id: Option<String>,
    pub auth_method: String,
}

#[derive(Clone)]
pub enum JwkKey {
    Ed25519([u8; 32]),
    Hs256(Vec<u8>),
}

/// Enterprise OIDC + Split-Duty RBAC Authorizer.
#[derive(Clone)]
pub struct OidcRbacAuthorizer {
    pub expected_issuer: String,
    pub expected_audience: String,
    pub jwks: BTreeMap<String, JwkKey>,
    /// Optional air-gapped static token map: `blake3(token) -> (subject, role)`.
    pub static_tokens: BTreeMap<[u8; 32], (String, ControlPlaneRole)>,
}

impl OidcRbacAuthorizer {
    pub fn new(issuer: &str, audience: &str) -> Self {
        Self {
            expected_issuer: issuer.to_string(),
            expected_audience: audience.to_string(),
            jwks: BTreeMap::new(),
            static_tokens: BTreeMap::new(),
        }
    }

    pub fn add_ed25519_jwk(&mut self, kid: &str, vk_bytes: [u8; 32]) {
        self.jwks.insert(kid.to_string(), JwkKey::Ed25519(vk_bytes));
    }

    pub fn add_hs256_key(&mut self, kid: &str, secret: &[u8]) {
        self.jwks
            .insert(kid.to_string(), JwkKey::Hs256(secret.to_vec()));
    }

    pub fn add_static_role_token(&mut self, token: &str, subject: &str, role: ControlPlaneRole) {
        let h = *blake3::hash(token.as_bytes()).as_bytes();
        self.static_tokens.insert(h, (subject.to_string(), role));
    }

    /// Mint a signed `EdDSA` RFC 7519 JWT (useful for local IdP testing, CLI `ctl`, and CI).
    pub fn issue_ed25519_jwt(
        kid: &str,
        signing_key: &SigningKey,
        claims: &OidcClaims,
    ) -> Result<String> {
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let hdr = JwtHeader {
            alg: "EdDSA".into(),
            kid: Some(kid.into()),
            typ: Some("JWT".into()),
        };
        let h_b64 = b64.encode(serde_json::to_vec(&hdr)?);
        let p_b64 = b64.encode(serde_json::to_vec(claims)?);
        let signing_input = format!("{h_b64}.{p_b64}");
        let sig = signing_key.sign(signing_input.as_bytes());
        let s_b64 = b64.encode(sig.to_bytes());
        Ok(format!("{signing_input}.{s_b64}"))
    }

    /// Mint a signed `HS256` RFC 7519 JWT.
    pub fn issue_hs256_jwt(kid: &str, secret: &[u8], claims: &OidcClaims) -> Result<String> {
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let hdr = JwtHeader {
            alg: "HS256".into(),
            kid: Some(kid.into()),
            typ: Some("JWT".into()),
        };
        let h_b64 = b64.encode(serde_json::to_vec(&hdr)?);
        let p_b64 = b64.encode(serde_json::to_vec(claims)?);
        let signing_input = format!("{h_b64}.{p_b64}");
        let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
        let tag = hmac::sign(&key, signing_input.as_bytes());
        let s_b64 = b64.encode(tag.as_ref());
        Ok(format!("{signing_input}.{s_b64}"))
    }

    /// Authenticate a Bearer token (either RFC 7519 JWT or mapped air-gapped static role token).
    pub fn authenticate(&self, auth_header: &str) -> Result<AuthenticatedPrincipal> {
        let token = auth_header
            .strip_prefix("Bearer ")
            .unwrap_or(auth_header)
            .trim();
        anyhow::ensure!(!token.is_empty(), "missing bearer token");

        // 1. Check air-gapped static token registry first if not 3-segment JWT
        if token.matches('.').count() != 2 {
            let h = *blake3::hash(token.as_bytes()).as_bytes();
            if let Some((sub, role)) = self.static_tokens.get(&h) {
                return Ok(AuthenticatedPrincipal {
                    subject: sub.clone(),
                    issuer: "static-airgapped".into(),
                    role: *role,
                    tenant_id: None,
                    auth_method: "static-token".into(),
                });
            }
            anyhow::bail!("unrecognized bearer token");
        }

        // 2. Parse & verify RFC 7519 JWT
        let parts: Vec<&str> = token.split('.').collect();
        anyhow::ensure!(parts.len() == 3, "malformed JWT");
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let hdr_bytes = b64.decode(parts[0]).context("decode JWT header")?;
        let payload_bytes = b64.decode(parts[1]).context("decode JWT payload")?;
        let sig_bytes = b64.decode(parts[2]).context("decode JWT signature")?;
        let hdr: JwtHeader = serde_json::from_slice(&hdr_bytes).context("parse JWT header")?;
        let claims: OidcClaims =
            serde_json::from_slice(&payload_bytes).context("parse JWT claims")?;

        let signing_input = format!("{}.{}", parts[0], parts[1]);
        let kid = hdr.kid.as_deref().unwrap_or("default");
        let jwk = self
            .jwks
            .get(kid)
            .ok_or_else(|| anyhow::anyhow!("unknown OIDC JWK kid `{kid}`"))?;

        match (hdr.alg.as_str(), jwk) {
            ("EdDSA", JwkKey::Ed25519(vk_raw)) => {
                let vk = VerifyingKey::from_bytes(vk_raw)
                    .map_err(|_| anyhow::anyhow!("invalid Ed25519 JWK"))?;
                let sig = EdSignature::from_slice(&sig_bytes)
                    .map_err(|_| anyhow::anyhow!("invalid EdDSA signature length"))?;
                vk.verify(signing_input.as_bytes(), &sig)
                    .map_err(|_| anyhow::anyhow!("EdDSA JWT signature verification failed"))?;
            }
            ("HS256", JwkKey::Hs256(secret)) => {
                let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
                hmac::verify(&key, signing_input.as_bytes(), &sig_bytes)
                    .map_err(|_| anyhow::anyhow!("HS256 JWT signature verification failed"))?;
            }
            (alg, _) => anyhow::bail!("unsupported or mismatched JWT alg `{alg}` for kid `{kid}`"),
        }

        let now_secs = now_unix_ms() / 1000;
        anyhow::ensure!(
            claims.iss == self.expected_issuer,
            "JWT issuer mismatch: expected `{}`, got `{}`",
            self.expected_issuer,
            claims.iss
        );
        anyhow::ensure!(
            claims.aud == self.expected_audience,
            "JWT audience mismatch: expected `{}`, got `{}`",
            self.expected_audience,
            claims.aud
        );
        anyhow::ensure!(claims.exp > now_secs, "JWT expired (exp={})", claims.exp);
        anyhow::ensure!(
            claims.nbf <= now_secs + 30,
            "JWT not yet valid (nbf={})",
            claims.nbf
        );

        let role = ControlPlaneRole::parse(&claims.smesh_role).ok_or_else(|| {
            anyhow::anyhow!("unknown smesh_role claim `{}`", claims.smesh_role)
        })?;

        Ok(AuthenticatedPrincipal {
            subject: claims.sub,
            issuer: claims.iss,
            role,
            tenant_id: claims.tenant_id,
            auth_method: format!("oidc-jwt-{}", hdr.alg),
        })
    }

    /// Authenticate AND enforce strict 4-role Separation of Duties (`401` vs `403`).
    pub fn authorize(
        &self,
        auth_header: &str,
        action: ControlPlaneAction,
    ) -> std::result::Result<AuthenticatedPrincipal, (u16, String)> {
        let principal = self
            .authenticate(auth_header)
            .map_err(|e| (401u16, format!("Unauthorized: {e}")))?;
        if !principal.role.permits(action) {
            return Err((
                403u16,
                format!(
                    "Forbidden (Separation of Duties): role `{}` is NOT permitted to perform `{action:?}`",
                    principal.role.as_str()
                ),
            ));
        }
        Ok(principal)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oidc_eddsa_and_hs256_four_role_separation_of_duties() {
        let mut authz = OidcRbacAuthorizer::new("https://idp.bank.internal", "sovereign-cleanroom");
        let sk = SigningKey::from_bytes(&[0x42u8; 32]);
        authz.add_ed25519_jwk("idp-key-2026", sk.verifying_key().to_bytes());
        authz.add_hs256_key("hmac-key-1", b"super-secret-idp-hmac-key-32-bytes!");

        let exp = (now_unix_ms() / 1000) + 3600;
        let mk = |sub: &str, role: &str| OidcClaims {
            sub: sub.into(),
            iss: "https://idp.bank.internal".into(),
            aud: "sovereign-cleanroom".into(),
            exp,
            nbf: 0,
            iat: exp - 3600,
            smesh_role: role.into(),
            tenant_id: Some("bank-us".into()),
        };

        let op_jwt = OidcRbacAuthorizer::issue_ed25519_jwt("idp-key-2026", &sk, &mk("sre@bank", "Operator")).unwrap();
        let dpo_jwt = OidcRbacAuthorizer::issue_ed25519_jwt("idp-key-2026", &sk, &mk("dpo@bank", "PrivacyOfficer")).unwrap();
        let analyst_jwt = OidcRbacAuthorizer::issue_hs256_jwt("hmac-key-1", b"super-secret-idp-hmac-key-32-bytes!", &mk("quant@bank", "Analyst")).unwrap();
        let auditor_jwt = OidcRbacAuthorizer::issue_ed25519_jwt("idp-key-2026", &sk, &mk("occ@reg", "ReadOnlyAuditor")).unwrap();

        // Operator can rotate keys/backups, CANNOT run analyst queries or mutate DP policy!
        assert!(authz.authorize(&format!("Bearer {op_jwt}"), ControlPlaneAction::OperateInfrastructure).is_ok());
        assert_eq!(
            authz.authorize(&format!("Bearer {op_jwt}"), ControlPlaneAction::ExecuteCleanRoomQuery).unwrap_err().0,
            403
        );
        assert_eq!(
            authz.authorize(&format!("Bearer {op_jwt}"), ControlPlaneAction::ConfigurePrivacyPolicy).unwrap_err().0,
            403
        );

        // PrivacyOfficer can configure DP policy, CANNOT rotate keys or run queries!
        assert!(authz.authorize(&format!("Bearer {dpo_jwt}"), ControlPlaneAction::ConfigurePrivacyPolicy).is_ok());
        assert_eq!(
            authz.authorize(&format!("Bearer {dpo_jwt}"), ControlPlaneAction::OperateInfrastructure).unwrap_err().0,
            403
        );

        // Analyst can run queries, CANNOT rotate keys or touch DP policy!
        assert!(authz.authorize(&format!("Bearer {analyst_jwt}"), ControlPlaneAction::ExecuteCleanRoomQuery).is_ok());
        assert_eq!(
            authz.authorize(&format!("Bearer {analyst_jwt}"), ControlPlaneAction::OperateInfrastructure).unwrap_err().0,
            403
        );

        // ReadOnlyAuditor can read health/receipts ONLY!
        assert!(authz.authorize(&format!("Bearer {auditor_jwt}"), ControlPlaneAction::ReadAuditAndHealth).is_ok());
        assert_eq!(
            authz.authorize(&format!("Bearer {auditor_jwt}"), ControlPlaneAction::ExecuteCleanRoomQuery).unwrap_err().0,
            403
        );

        // Tampered JWT fails closed with 401
        let bad = format!("Bearer {}X", &op_jwt[..op_jwt.len() - 1]);
        assert_eq!(
            authz.authorize(&bad, ControlPlaneAction::ReadAuditAndHealth).unwrap_err().0,
            401
        );

        // Air-gapped static role token enforcement
        authz.add_static_role_token("airgap-dpo-token", "dpo-airgap", ControlPlaneRole::PrivacyOfficer);
        assert!(authz.authorize("Bearer airgap-dpo-token", ControlPlaneAction::ConfigurePrivacyPolicy).is_ok());
        assert_eq!(
            authz.authorize("Bearer airgap-dpo-token", ControlPlaneAction::OperateInfrastructure).unwrap_err().0,
            403
        );
    }
}
