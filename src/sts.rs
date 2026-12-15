//! The two STS calls the tool needs, behind a trait so that the login logic
//! can be tested without the network.

use std::future::Future;

use aws_config::meta::region::ProvideRegion;
use aws_config::profile::ProfileFileRegionProvider;
use aws_config::{BehaviorVersion, Region, SdkConfig};
use aws_sdk_sts::config::Credentials;
use aws_sdk_sts::error::{DisplayErrorContext, ProvideErrorMetadata, SdkError};

use crate::credentials_file::ProfileCredentials;

const FALLBACK_REGION: &str = "us-east-1";

#[derive(Debug, Clone, PartialEq)]
pub struct TempCredentials {
    pub credentials: ProfileCredentials,
    /// Seconds since the Unix epoch.
    pub expires_at: i64,
}

#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum StsError {
    #[error("AWS rejected the MFA code")]
    InvalidMfaCode,
    /// The credentials used to sign the request are expired or invalid.
    #[error("credentials rejected: {0}")]
    CredentialsRejected(String),
    #[error("access denied: {0}")]
    AccessDenied(String),
    #[error("{0}")]
    Other(String),
}

pub trait Sts: Clone + Send + Sync + 'static {
    fn get_session_token(
        &self,
        source: ProfileCredentials,
        serial: String,
        code: String,
        duration_secs: i32,
    ) -> impl Future<Output = Result<TempCredentials, StsError>> + Send;

    fn assume_role(
        &self,
        session: ProfileCredentials,
        role_arn: String,
        session_name: String,
        duration_secs: i32,
    ) -> impl Future<Output = Result<TempCredentials, StsError>> + Send;
}

#[derive(Clone)]
pub struct SdkSts {
    base: SdkConfig,
}

impl SdkSts {
    /// The region comes from the configuration file, then from the source
    /// profile in `~/.aws/config`, then falls back to `us-east-1`.
    pub async fn new(region: Option<&str>, source_profile: &str) -> Self {
        let region = match region {
            Some(region) => Region::new(region.to_string()),
            None => ProfileFileRegionProvider::builder()
                .profile_name(source_profile)
                .build()
                .region()
                .await
                .unwrap_or_else(|| Region::new(FALLBACK_REGION)),
        };
        let base = aws_config::defaults(BehaviorVersion::latest())
            .region(region)
            .no_credentials()
            .load()
            .await;
        Self { base }
    }

    pub fn region(&self) -> &str {
        self.base.region().map_or(FALLBACK_REGION, Region::as_ref)
    }

    fn client(&self, credentials: ProfileCredentials) -> aws_sdk_sts::Client {
        let credentials = Credentials::new(
            credentials.access_key_id,
            credentials.secret_access_key,
            credentials.session_token,
            None,
            "aws-auth",
        );
        let config = aws_sdk_sts::config::Builder::from(&self.base)
            .credentials_provider(credentials)
            .build();
        aws_sdk_sts::Client::from_conf(config)
    }
}

impl Sts for SdkSts {
    async fn get_session_token(
        &self,
        source: ProfileCredentials,
        serial: String,
        code: String,
        duration_secs: i32,
    ) -> Result<TempCredentials, StsError> {
        let output = self
            .client(source)
            .get_session_token()
            .serial_number(serial)
            .token_code(code)
            .duration_seconds(duration_secs)
            .send()
            .await
            .map_err(classify)?;
        convert(output.credentials())
    }

    async fn assume_role(
        &self,
        session: ProfileCredentials,
        role_arn: String,
        session_name: String,
        duration_secs: i32,
    ) -> Result<TempCredentials, StsError> {
        let output = self
            .client(session)
            .assume_role()
            .role_arn(role_arn)
            .role_session_name(session_name)
            .duration_seconds(duration_secs)
            .send()
            .await
            .map_err(classify)?;
        convert(output.credentials())
    }
}

fn convert(
    credentials: Option<&aws_sdk_sts::types::Credentials>,
) -> Result<TempCredentials, StsError> {
    let credentials =
        credentials.ok_or_else(|| StsError::Other("STS returned no credentials".into()))?;
    Ok(TempCredentials {
        credentials: ProfileCredentials {
            access_key_id: credentials.access_key_id().to_string(),
            secret_access_key: credentials.secret_access_key().to_string(),
            session_token: Some(credentials.session_token().to_string()),
        },
        expires_at: credentials.expiration().secs(),
    })
}

fn classify<E, R>(error: SdkError<E, R>) -> StsError
where
    E: ProvideErrorMetadata + std::error::Error + 'static,
    R: std::fmt::Debug,
{
    match error.code() {
        Some(code) => classify_service_error(code, error.message().unwrap_or_default()),
        // Not an answer from STS: network, DNS, TLS, timeout.
        None => StsError::Other(DisplayErrorContext(&error).to_string()),
    }
}

fn classify_service_error(code: &str, message: &str) -> StsError {
    match code {
        "AccessDenied" if message.contains("MultiFactorAuthentication failed") => {
            StsError::InvalidMfaCode
        }
        "AccessDenied" => StsError::AccessDenied(message.to_string()),
        "ExpiredToken" | "ExpiredTokenException" | "InvalidClientTokenId" => {
            StsError::CredentialsRejected(message.to_string())
        }
        _ => StsError::Other(format!("{code}: {message}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_service_errors() {
        assert_eq!(
            classify_service_error(
                "AccessDenied",
                "MultiFactorAuthentication failed with invalid MFA one time pass code."
            ),
            StsError::InvalidMfaCode
        );
        assert_eq!(
            classify_service_error(
                "AccessDenied",
                "User is not authorized to perform: sts:AssumeRole"
            ),
            StsError::AccessDenied("User is not authorized to perform: sts:AssumeRole".into())
        );
        assert!(matches!(
            classify_service_error(
                "ExpiredToken",
                "The security token included in the request is expired"
            ),
            StsError::CredentialsRejected(_)
        ));
        assert_eq!(
            classify_service_error("ValidationError", "bad duration"),
            StsError::Other("ValidationError: bad duration".into())
        );
    }
}
