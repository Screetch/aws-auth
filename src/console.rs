//! `aws-auth console`: opens the AWS web console already signed in with the
//! temporary credentials of a profile, through the AWS federation endpoint.
//!
//! Reference: "Enable custom identity broker access to the AWS console" in the
//! IAM user guide. Only the commercial `aws` partition is supported.

use std::process::{Command, Stdio};
use std::time::Duration;

use anyhow::{Context, Result, bail};

use crate::credentials_file::ProfileCredentials;

const FEDERATION_ENDPOINT: &str = "https://signin.aws.amazon.com/federation";
const ISSUER: &str = "aws-auth";

pub fn destination(region: &str) -> String {
    format!("https://console.aws.amazon.com/console/home?region={region}")
}

/// Exchanges the credentials for a sign-in token and returns the URL that
/// signs the browser in. The URL must be used within 15 minutes. Blocking.
pub fn signin_url(credentials: &ProfileCredentials, destination: &str) -> Result<String> {
    let request = signin_token_request(credentials)?;
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(20)))
        .build()
        .into();
    let body = agent
        .get(&request)
        .call()
        .and_then(|mut response| response.body_mut().read_to_string())
        .map_err(describe_http_error)?;
    let token = parse_signin_token(&body)?;
    Ok(login_url(&token, destination))
}

/// The request URL carries the credentials, so it must never be logged.
fn signin_token_request(credentials: &ProfileCredentials) -> Result<String> {
    let session_token = credentials
        .session_token
        .as_deref()
        .context("the console needs temporary credentials, this profile has no session token")?;
    let session = serde_json::json!({
        "sessionId": credentials.access_key_id,
        "sessionKey": credentials.secret_access_key,
        "sessionToken": session_token,
    });
    Ok(format!(
        "{FEDERATION_ENDPOINT}?Action=getSigninToken&Session={}",
        percent_encode(&session.to_string())
    ))
}

fn parse_signin_token(body: &str) -> Result<String> {
    #[derive(serde::Deserialize)]
    struct Response {
        #[serde(rename = "SigninToken")]
        signin_token: String,
    }
    let response: Response = serde_json::from_str(body)
        .ok()
        .context("unexpected answer from the AWS sign-in endpoint")?;
    Ok(response.signin_token)
}

fn login_url(signin_token: &str, destination: &str) -> String {
    format!(
        "{FEDERATION_ENDPOINT}?Action=login&Issuer={}&Destination={}&SigninToken={}",
        percent_encode(ISSUER),
        percent_encode(destination),
        percent_encode(signin_token)
    )
}

/// Errors are reworded so that the request URL, which holds the credentials,
/// can never end up in a message.
fn describe_http_error(error: ureq::Error) -> anyhow::Error {
    match error {
        ureq::Error::StatusCode(status) => {
            anyhow::anyhow!("the AWS sign-in endpoint refused the credentials (HTTP {status})")
        }
        ureq::Error::BadUri(_) => anyhow::anyhow!("invalid sign-in request"),
        other => anyhow::anyhow!("cannot reach the AWS sign-in endpoint: {other}"),
    }
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 3);
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

pub fn open_in_browser(url: &str) -> Result<()> {
    let opener = if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    };
    let status = Command::new(opener)
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .with_context(|| format!("cannot run `{opener}`: use --print-url instead"))?;
    if !status.success() {
        bail!("`{opener}` could not open the browser: use --print-url instead");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn credentials(token: Option<&str>) -> ProfileCredentials {
        ProfileCredentials {
            access_key_id: "ASIAKEY".into(),
            secret_access_key: "sec/ret+key".into(),
            session_token: token.map(str::to_string),
        }
    }

    #[test]
    fn percent_encodes_everything_but_unreserved_characters() {
        assert_eq!(percent_encode("aZ09-_.~"), "aZ09-_.~");
        assert_eq!(percent_encode("a b/c+d=e&f?"), "a%20b%2Fc%2Bd%3De%26f%3F");
        assert_eq!(percent_encode("é"), "%C3%A9");
    }

    #[test]
    fn builds_the_signin_token_request() {
        let url = signin_token_request(&credentials(Some("tok/en=="))).unwrap();
        let (base, session) = url.split_once("&Session=").unwrap();
        assert_eq!(
            base,
            "https://signin.aws.amazon.com/federation?Action=getSigninToken"
        );
        // Encoded JSON: no raw quote, slash or plus may survive.
        assert!(!session.contains(['"', '/', '+', '{']), "{session}");
        assert!(session.contains("%22sessionId%22%3A%22ASIAKEY%22"));
        assert!(session.contains("%22sessionKey%22%3A%22sec%2Fret%2Bkey%22"));
        assert!(session.contains("%22sessionToken%22%3A%22tok%2Fen%3D%3D%22"));
    }

    #[test]
    fn refuses_long_term_credentials() {
        assert!(signin_token_request(&credentials(None)).is_err());
    }

    #[test]
    fn parses_the_signin_token() {
        assert_eq!(
            parse_signin_token(r#"{"SigninToken":"abc-123"}"#).unwrap(),
            "abc-123"
        );
        assert!(parse_signin_token("<html>error</html>").is_err());
        assert!(parse_signin_token("{}").is_err());
    }

    #[test]
    fn builds_the_login_url() {
        let url = login_url("to/ken", &destination("eu-central-1"));
        assert_eq!(
            url,
            "https://signin.aws.amazon.com/federation?Action=login&Issuer=aws-auth\
             &Destination=https%3A%2F%2Fconsole.aws.amazon.com%2Fconsole%2Fhome%3Fregion%3Deu-central-1\
             &SigninToken=to%2Fken"
        );
    }

    #[test]
    fn http_errors_never_expose_the_request() {
        let secret_url = "https://signin.aws.amazon.com/federation?Session=SECRET".to_string();
        let message = describe_http_error(ureq::Error::BadUri(secret_url)).to_string();
        assert!(!message.contains("SECRET"));
        let message = describe_http_error(ureq::Error::StatusCode(400)).to_string();
        assert!(message.contains("HTTP 400"));
    }
}
