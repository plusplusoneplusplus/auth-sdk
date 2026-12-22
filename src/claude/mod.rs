mod credentials;
pub(crate) mod keychain;
pub(crate) mod persist;
mod provider;
mod refresh;

pub use credentials::{
    read_credentials, ClaudeCredentialSources, ClaudeToken, CREDENTIALS_FILE,
    MACOS_KEYCHAIN_SERVICE,
};
pub use persist::PersistFields;
pub use provider::{acquire_token, ClaudeTokenOptions};
pub use refresh::{
    is_expired, is_expired_at, refresh_token, ClaudeRefreshOptions, ClaudeRefreshResponse,
    DEFAULT_CLIENT_ID, DEFAULT_SCOPES, EXPIRY_MARGIN_MS, TOKEN_ENDPOINT,
};
