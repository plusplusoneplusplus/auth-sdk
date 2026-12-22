use std::path::Path;

use super::refresh::ClaudeRefreshResponse;

/// Fields to persist into the `claudeAiOauth` section of the credentials JSON.
/// This is a write-only view; fields not present here are preserved from the
/// existing credential file.
pub struct PersistFields<'a> {
    pub access_token: &'a str,
    pub refresh_token: &'a str,
    pub expires_at: u64,
    pub scopes: &'a [String],
    pub subscription_type: Option<&'a str>,
    pub rate_limit_tier: Option<&'a str>,
}

impl<'a> From<&'a ClaudeRefreshResponse> for PersistFields<'a> {
    fn from(r: &'a ClaudeRefreshResponse) -> Self {
        Self {
            access_token: r.access_token.expose(),
            refresh_token: r.refresh_token.expose(),
            expires_at: r.expires_at,
            scopes: &r.scopes,
            subscription_type: None,
            rate_limit_tier: None,
        }
    }
}

pub(super) fn merge_fields(
    existing: &serde_json::Value,
    fields: &PersistFields<'_>,
) -> serde_json::Value {
    let mut root = match existing {
        serde_json::Value::Object(_) => existing.clone(),
        _ => serde_json::Value::Object(serde_json::Map::new()),
    };
    let obj = root.as_object_mut().unwrap();

    let mut oauth = match obj.remove("claudeAiOauth") {
        Some(serde_json::Value::Object(m)) => m,
        _ => serde_json::Map::new(),
    };

    oauth.insert("accessToken".into(), fields.access_token.into());
    oauth.insert("refreshToken".into(), fields.refresh_token.into());
    oauth.insert("expiresAt".into(), fields.expires_at.into());
    oauth.insert(
        "scopes".into(),
        serde_json::Value::Array(
            fields.scopes.iter().map(|s| serde_json::Value::String(s.clone())).collect(),
        ),
    );
    if let Some(st) = fields.subscription_type {
        oauth.insert("subscriptionType".into(), st.into());
    }
    if let Some(rlt) = fields.rate_limit_tier {
        oauth.insert("rateLimitTier".into(), rlt.into());
    }

    obj.insert("claudeAiOauth".into(), serde_json::Value::Object(oauth));

    root
}

/// Replaces `path` in one rename. The new file is owner-only.
pub(crate) fn atomic_write(path: &Path, content: &str) -> std::io::Result<()> {
    use std::io::Write;

    let dir = path.parent().unwrap_or(Path::new("."));
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(content.as_bytes())?;
    tmp.flush()?;
    tmp.as_file().sync_all()?;
    tmp.persist(path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Secret;

    fn default_fields() -> PersistFields<'static> {
        PersistFields {
            access_token: "new-access",
            refresh_token: "new-refresh",
            expires_at: 1700000000000,
            scopes: &[],
            subscription_type: None,
            rate_limit_tier: None,
        }
    }

    #[test]
    fn merge_creates_claude_ai_oauth_section() {
        let existing = serde_json::json!({});
        let result = merge_fields(&existing, &default_fields());
        let oauth = result["claudeAiOauth"].as_object().unwrap();
        assert_eq!(oauth["accessToken"], "new-access");
        assert_eq!(oauth["refreshToken"], "new-refresh");
        assert_eq!(oauth["expiresAt"], 1700000000000u64);
    }

    #[test]
    fn merge_preserves_sibling_keys() {
        let existing = serde_json::json!({
            "mcpOAuth": {"plugin:figma": {"token": "xyz"}},
            "someOtherKey": 42
        });
        let result = merge_fields(&existing, &default_fields());
        assert_eq!(result["mcpOAuth"]["plugin:figma"]["token"], "xyz");
        assert_eq!(result["someOtherKey"], 42);
        assert_eq!(result["claudeAiOauth"]["accessToken"], "new-access");
    }

    #[test]
    fn merge_preserves_existing_oauth_fields() {
        let existing = serde_json::json!({
            "claudeAiOauth": {
                "accessToken": "old-access",
                "refreshToken": "old-refresh",
                "subscriptionType": "pro",
                "rateLimitTier": "default",
                "clientId": "original-client"
            }
        });
        let result = merge_fields(&existing, &default_fields());
        let oauth = result["claudeAiOauth"].as_object().unwrap();
        assert_eq!(oauth["accessToken"], "new-access");
        assert_eq!(oauth["refreshToken"], "new-refresh");
        assert_eq!(oauth["clientId"], "original-client");
        assert_eq!(oauth["subscriptionType"], "pro");
    }

    #[test]
    fn merge_updates_subscription_and_rate_limit() {
        let scopes = vec!["user:inference".to_owned()];
        let fields = PersistFields {
            access_token: "tok",
            refresh_token: "rt",
            expires_at: 999,
            scopes: &scopes,
            subscription_type: Some("max"),
            rate_limit_tier: Some("tier-1"),
        };
        let result = merge_fields(&serde_json::json!({}), &fields);
        let oauth = result["claudeAiOauth"].as_object().unwrap();
        assert_eq!(oauth["subscriptionType"], "max");
        assert_eq!(oauth["rateLimitTier"], "tier-1");
        assert_eq!(oauth["scopes"], serde_json::json!(["user:inference"]));
    }

    #[test]
    fn merge_replaces_non_object_existing() {
        let existing = serde_json::json!("not an object");
        let result = merge_fields(&existing, &default_fields());
        assert!(result["claudeAiOauth"].is_object());
    }

    #[test]
    fn merge_replaces_non_object_oauth() {
        let existing = serde_json::json!({"claudeAiOauth": "string"});
        let result = merge_fields(&existing, &default_fields());
        assert_eq!(result["claudeAiOauth"]["accessToken"], "new-access");
    }

    /// spec: CL-6. Exact bytes written for a credential file with sibling keys, so a change
    /// to key names, order handling or number formatting is caught.
    #[test]
    fn cl_6_merge_golden() {
        let existing: serde_json::Value = serde_json::from_str(
            r#"{"mcpOAuth":{"figma":{"token":"keep"}},"claudeAiOauth":{"accessToken":"old","refreshToken":"old-rt","expiresAt":1,"scopes":["user:inference"],"subscriptionType":"max","clientId":"keep-me"},"z":[1,2]}"#,
        )
        .unwrap();
        let scopes = vec!["user:profile".to_owned(), "user:inference".to_owned()];
        let fields = PersistFields {
            access_token: "sk-ant-oat01-new",
            refresh_token: "sk-ant-ort01-new",
            expires_at: 1_800_000_000_123,
            scopes: &scopes,
            subscription_type: None,
            rate_limit_tier: None,
        };
        assert_eq!(
            serde_json::to_string(&merge_fields(&existing, &fields)).unwrap(),
            r#"{"claudeAiOauth":{"accessToken":"sk-ant-oat01-new","clientId":"keep-me","expiresAt":1800000000123,"refreshToken":"sk-ant-ort01-new","scopes":["user:profile","user:inference"],"subscriptionType":"max"},"mcpOAuth":{"figma":{"token":"keep"}},"z":[1,2]}"#
        );
    }

    #[test]
    fn cl_6_atomic_write_replaces_whole_file_on_one_line() {
        // spec: CL-6
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".credentials.json");
        std::fs::write(&path, "old content that is much longer than the new one").unwrap();
        let json = serde_json::to_string(&merge_fields(&serde_json::json!({}), &default_fields()))
            .unwrap();
        atomic_write(&path, &json).unwrap();
        let content = std::fs::read_to_string(&path).unwrap();
        assert_eq!(content, json);
        assert!(!content.contains('\n'), "Keychain readers need single-line JSON");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1, "no temp file left");
    }

    #[cfg(unix)]
    #[test]
    fn cl_6_atomic_write_creates_owner_only_files() {
        // spec: CL-6
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".credentials.json");
        atomic_write(&path, "{}").unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn from_refresh_response() {
        let response = ClaudeRefreshResponse {
            access_token: Secret::new("acc".into()),
            refresh_token: Secret::new("ref".into()),
            expires_at: 12345,
            scopes: vec!["a".into(), "b".into()],
        };
        let fields = PersistFields::from(&response);
        assert_eq!(fields.access_token, "acc");
        assert_eq!(fields.refresh_token, "ref");
        assert_eq!(fields.expires_at, 12345);
        assert_eq!(fields.scopes, &["a", "b"]);
        assert!(fields.subscription_type.is_none());
        assert!(fields.rate_limit_tier.is_none());
    }
}
