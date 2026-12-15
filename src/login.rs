//! Login flow: reuse or open the MFA session, assume every role in parallel,
//! then write all new credentials in a single atomic update.

use std::path::Path;

use anyhow::{Context, Result, anyhow, bail, ensure};

use crate::config::{Config, Profile};
use crate::credentials_file::{self, ProfileCredentials};
use crate::state::{Entry, State};
use crate::sts::{Sts, StsError, TempCredentials};

/// A recorded MFA session is reused only if it has more than this left.
const SESSION_REUSE_MARGIN_SECS: i64 = 600;

pub struct Env<'a> {
    pub config: &'a Config,
    pub credentials_path: &'a Path,
    pub state_path: &'a Path,
    /// Seconds since the Unix epoch.
    pub now: i64,
}

#[derive(Default)]
pub struct Options {
    /// Profiles to refresh. Empty means all configured profiles.
    pub profiles: Vec<String>,
    pub mfa_code: Option<String>,
    pub force_mfa: bool,
}

#[derive(Debug, PartialEq)]
pub enum SessionOutcome {
    Reused {
        expires_at: i64,
    },
    Renewed {
        expires_at: i64,
        reason: &'static str,
    },
}

#[derive(Debug)]
pub struct Outcome {
    pub session: SessionOutcome,
    /// One entry per requested profile: its expiration, or why it failed.
    pub profiles: Vec<(String, Result<i64, StsError>)>,
}

impl Outcome {
    pub fn all_succeeded(&self) -> bool {
        self.profiles.iter().all(|(_, result)| result.is_ok())
    }
}

pub fn is_valid_mfa_code(code: &str) -> bool {
    code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit())
}

pub async fn login<S: Sts>(
    env: &Env<'_>,
    sts: &S,
    mut options: Options,
    prompt: &mut dyn FnMut() -> Result<String>,
) -> Result<Outcome> {
    let config = env.config;
    let targets = select_profiles(&config.profiles, &options.profiles)?;
    let content = credentials_file::read(env.credentials_path)?;
    let mut state = State::load(env.state_path);

    let renew_reason = if options.force_mfa {
        Some("--force-mfa")
    } else if options.mfa_code.is_some() {
        Some("an MFA code was given")
    } else {
        None
    };
    let reusable = match renew_reason {
        Some(_) => None,
        None => reusable_session(&content, &state, &config.mfa.session_profile, env.now),
    };

    let (mut session, mut renewed) = match reusable {
        Some(session) => (session, None),
        None => {
            let reason = renew_reason.unwrap_or("no valid session on record");
            let session = open_session(env, sts, &content, &mut options, prompt).await?;
            (session, Some(reason))
        }
    };

    let mut results = assume_all(sts, &session.credentials, &targets, &config.session_name).await;

    // The record said the session was valid but AWS disagrees (revoked, clock
    // drift, file edited by hand): open a new one and try once more.
    let rejected = |results: &[Result<TempCredentials, StsError>]| {
        results
            .iter()
            .any(|result| matches!(result, Err(StsError::CredentialsRejected(_))))
    };
    if renewed.is_none() && rejected(&results) {
        session = open_session(env, sts, &content, &mut options, prompt).await?;
        renewed = Some("AWS rejected the recorded session");
        results = assume_all(sts, &session.credentials, &targets, &config.session_name).await;
    }

    let mut updates: Vec<(String, ProfileCredentials)> = Vec::new();
    if renewed.is_some() {
        record(
            &mut updates,
            &mut state,
            &config.mfa.session_profile,
            &session,
        );
    }
    for (profile, result) in targets.iter().zip(&results) {
        if let Ok(credentials) = result {
            record(&mut updates, &mut state, &profile.name, credentials);
        }
    }
    if !updates.is_empty() {
        // Re-read just before writing to keep the window for lost concurrent
        // edits as small as possible.
        let latest = credentials_file::read(env.credentials_path)?;
        let updated = credentials_file::apply(&latest, &updates);
        credentials_file::write_atomic(env.credentials_path, &updated)?;
        if let Err(error) = state.save(env.state_path) {
            eprintln!("warning: credentials were written but the state was not: {error:#}");
        }
    }

    Ok(Outcome {
        session: match renewed {
            Some(reason) => SessionOutcome::Renewed {
                expires_at: session.expires_at,
                reason,
            },
            None => SessionOutcome::Reused {
                expires_at: session.expires_at,
            },
        },
        profiles: targets
            .iter()
            .zip(results)
            .map(|(profile, result)| (profile.name.clone(), result.map(|c| c.expires_at)))
            .collect(),
    })
}

fn record(
    updates: &mut Vec<(String, ProfileCredentials)>,
    state: &mut State,
    profile: &str,
    credentials: &TempCredentials,
) {
    updates.push((profile.to_string(), credentials.credentials.clone()));
    state.set(
        profile,
        Entry {
            expires_at: credentials.expires_at,
        },
    );
}

fn select_profiles<'a>(
    configured: &'a [Profile],
    requested: &[String],
) -> Result<Vec<&'a Profile>> {
    if requested.is_empty() {
        return Ok(configured.iter().collect());
    }
    requested
        .iter()
        .map(|name| {
            configured
                .iter()
                .find(|p| &p.name == name)
                .with_context(|| {
                    let known: Vec<&str> = configured.iter().map(|p| p.name.as_str()).collect();
                    format!(
                        "unknown profile '{name}' (configured: {})",
                        known.join(", ")
                    )
                })
        })
        .collect()
}

/// The MFA session from the credentials file, if the state says it still has
/// enough time left.
fn reusable_session(
    content: &str,
    state: &State,
    session_profile: &str,
    now: i64,
) -> Option<TempCredentials> {
    let entry = state.get(session_profile)?;
    if entry.expires_at - now <= SESSION_REUSE_MARGIN_SECS {
        return None;
    }
    let credentials = credentials_file::read_profile(content, session_profile)?;
    credentials.session_token.as_ref()?;
    Some(TempCredentials {
        credentials,
        expires_at: entry.expires_at,
    })
}

async fn open_session<S: Sts>(
    env: &Env<'_>,
    sts: &S,
    content: &str,
    options: &mut Options,
    prompt: &mut dyn FnMut() -> Result<String>,
) -> Result<TempCredentials> {
    let mfa = &env.config.mfa;
    let source =
        credentials_file::read_profile(content, &mfa.source_profile).with_context(|| {
            format!(
                "profile [{}] with the long-term keys is missing from {}",
                mfa.source_profile,
                env.credentials_path.display()
            )
        })?;
    let code = match options.mfa_code.take() {
        Some(code) => code,
        None => prompt()?,
    };
    let code = code.trim().to_string();
    ensure!(
        is_valid_mfa_code(&code),
        "the MFA code must be exactly 6 digits"
    );

    match sts
        .get_session_token(source, mfa.serial.clone(), code, mfa.duration_secs)
        .await
    {
        Ok(session) => Ok(session),
        Err(StsError::InvalidMfaCode) => bail!(
            "AWS rejected the MFA code for {}: check the code and that it was not already used",
            mfa.serial
        ),
        Err(StsError::CredentialsRejected(message)) => bail!(
            "AWS rejected the long-term keys of profile [{}]: {message}",
            mfa.source_profile
        ),
        Err(error) => Err(anyhow!(error).context("cannot open the MFA session")),
    }
}

async fn assume_all<S: Sts>(
    sts: &S,
    session: &ProfileCredentials,
    targets: &[&Profile],
    session_name: &str,
) -> Vec<Result<TempCredentials, StsError>> {
    let tasks: Vec<_> = targets
        .iter()
        .map(|profile| {
            let sts = sts.clone();
            let session = session.clone();
            let role_arn = profile.role_arn.clone();
            let session_name = session_name.to_string();
            let duration_secs = profile.duration_secs;
            tokio::spawn(async move {
                sts.assume_role(session, role_arn, session_name, duration_secs)
                    .await
            })
        })
        .collect();

    let mut results = Vec::with_capacity(tasks.len());
    for task in tasks {
        results.push(match task.await {
            Ok(result) => result,
            Err(error) => Err(StsError::Other(format!("internal task failure: {error}"))),
        });
    }
    results
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use super::*;

    const NOW: i64 = 1_800_000_000;
    const ARN_PROD: &str = "arn:aws:iam::222222222222:role/Admin";
    const ARN_STAGING: &str = "arn:aws:iam::333333333333:role/Admin";

    const CONFIG: &str = r#"
        [mfa]
        serial = "arn:aws:iam::111111111111:mfa/phone"
        session_profile = "session"

        [defaults]
        role_name = "Admin"

        [profiles.production]
        account_id = "222222222222"

        [profiles.staging]
        account_id = "333333333333"
    "#;

    const CREDENTIALS: &str = "\
[default]
aws_access_key_id = AKLONGTERM
aws_secret_access_key = SKLONGTERM

[unrelated]
aws_access_key_id = AKUNRELATED
aws_secret_access_key = SKUNRELATED
";

    #[derive(Default)]
    struct Calls {
        mfa_codes: Vec<String>,
        /// (access key of the session used, role ARN)
        assumed: Vec<(String, String)>,
    }

    #[derive(Clone, Default)]
    struct FakeSts {
        calls: Arc<Mutex<Calls>>,
        failures: Arc<Mutex<HashMap<String, StsError>>>,
        /// Session access keys that AWS no longer accepts.
        rejected_sessions: Arc<Mutex<Vec<String>>>,
        reject_mfa: bool,
    }

    impl Sts for FakeSts {
        async fn get_session_token(
            &self,
            source: ProfileCredentials,
            _serial: String,
            code: String,
            duration_secs: i32,
        ) -> Result<TempCredentials, StsError> {
            assert_eq!(source.access_key_id, "AKLONGTERM");
            let mut calls = self.calls.lock().unwrap();
            calls.mfa_codes.push(code);
            if self.reject_mfa {
                return Err(StsError::InvalidMfaCode);
            }
            let n = calls.mfa_codes.len();
            Ok(TempCredentials {
                credentials: ProfileCredentials {
                    access_key_id: format!("AKSESSION{n}"),
                    secret_access_key: format!("SKSESSION{n}"),
                    session_token: Some(format!("TKSESSION{n}")),
                },
                expires_at: NOW + i64::from(duration_secs),
            })
        }

        async fn assume_role(
            &self,
            session: ProfileCredentials,
            role_arn: String,
            _session_name: String,
            duration_secs: i32,
        ) -> Result<TempCredentials, StsError> {
            self.calls
                .lock()
                .unwrap()
                .assumed
                .push((session.access_key_id.clone(), role_arn.clone()));
            if self
                .rejected_sessions
                .lock()
                .unwrap()
                .contains(&session.access_key_id)
            {
                return Err(StsError::CredentialsRejected("expired".into()));
            }
            if let Some(error) = self.failures.lock().unwrap().get(&role_arn) {
                return Err(error.clone());
            }
            let account = &role_arn[13..25];
            Ok(TempCredentials {
                credentials: ProfileCredentials {
                    access_key_id: format!("AKROLE{account}"),
                    secret_access_key: format!("SKROLE{account}"),
                    session_token: Some(format!("TKROLE{account}")),
                },
                expires_at: NOW + i64::from(duration_secs),
            })
        }
    }

    struct Fixture {
        _dir: tempfile::TempDir,
        config: Config,
        credentials_path: std::path::PathBuf,
        state_path: std::path::PathBuf,
        sts: FakeSts,
        now: i64,
        prompts: usize,
    }

    impl Fixture {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let credentials_path = dir.path().join("credentials");
            std::fs::write(&credentials_path, CREDENTIALS).unwrap();
            Self {
                state_path: dir.path().join("state.toml"),
                credentials_path,
                _dir: dir,
                config: crate::config::parse(CONFIG).unwrap(),
                sts: FakeSts::default(),
                now: NOW,
                prompts: 0,
            }
        }

        async fn login(&mut self, options: Options) -> Result<Outcome> {
            let env = Env {
                config: &self.config,
                credentials_path: &self.credentials_path,
                state_path: &self.state_path,
                now: self.now,
            };
            let prompts = &mut self.prompts;
            let mut prompt = || {
                *prompts += 1;
                Ok("123456".to_string())
            };
            login(&env, &self.sts, options, &mut prompt).await
        }

        fn profile(&self, name: &str) -> Option<ProfileCredentials> {
            let content = std::fs::read_to_string(&self.credentials_path).unwrap();
            credentials_file::read_profile(&content, name)
        }

        fn mfa_calls(&self) -> usize {
            self.sts.calls.lock().unwrap().mfa_codes.len()
        }
    }

    #[tokio::test]
    async fn first_login_asks_for_mfa_and_writes_every_profile() {
        let mut fx = Fixture::new();

        let outcome = fx.login(Options::default()).await.unwrap();

        assert_eq!(fx.prompts, 1);
        assert!(matches!(outcome.session, SessionOutcome::Renewed { .. }));
        assert!(outcome.all_succeeded());
        assert_eq!(fx.profile("session").unwrap().access_key_id, "AKSESSION1");
        assert_eq!(
            fx.profile("production").unwrap().access_key_id,
            "AKROLE222222222222"
        );
        assert_eq!(
            fx.profile("staging").unwrap().access_key_id,
            "AKROLE333333333333"
        );
        assert_eq!(fx.profile("default").unwrap().access_key_id, "AKLONGTERM");
        assert_eq!(
            fx.profile("unrelated").unwrap().access_key_id,
            "AKUNRELATED"
        );
        assert_eq!(
            outcome.profiles[0],
            ("production".to_string(), Ok(NOW + 3600))
        );
    }

    #[tokio::test]
    async fn second_login_reuses_the_session_without_mfa() {
        let mut fx = Fixture::new();
        fx.login(Options::default()).await.unwrap();
        fx.now += 3600;

        let outcome = fx.login(Options::default()).await.unwrap();

        assert_eq!(fx.prompts, 1);
        assert_eq!(fx.mfa_calls(), 1);
        assert_eq!(
            outcome.session,
            SessionOutcome::Reused {
                expires_at: NOW + 12 * 3600
            }
        );
        assert!(outcome.all_succeeded());
    }

    #[tokio::test]
    async fn session_close_to_expiry_is_renewed() {
        let mut fx = Fixture::new();
        fx.login(Options::default()).await.unwrap();
        fx.now += 12 * 3600 - 300;

        fx.login(Options::default()).await.unwrap();

        assert_eq!(fx.prompts, 2);
        assert_eq!(fx.profile("session").unwrap().access_key_id, "AKSESSION2");
    }

    #[tokio::test]
    async fn force_mfa_and_explicit_code_renew_the_session() {
        let mut fx = Fixture::new();
        fx.login(Options::default()).await.unwrap();

        fx.login(Options {
            force_mfa: true,
            ..Options::default()
        })
        .await
        .unwrap();
        assert_eq!(fx.prompts, 2);

        fx.login(Options {
            mfa_code: Some("654321".into()),
            ..Options::default()
        })
        .await
        .unwrap();
        assert_eq!(fx.prompts, 2, "an explicit code must not prompt");
        assert_eq!(
            fx.sts.calls.lock().unwrap().mfa_codes,
            ["123456", "123456", "654321"]
        );
    }

    #[tokio::test]
    async fn session_missing_from_the_credentials_file_asks_for_mfa() {
        let mut fx = Fixture::new();
        fx.login(Options::default()).await.unwrap();
        // Back to the initial file: the state still says the session is valid.
        std::fs::write(&fx.credentials_path, CREDENTIALS).unwrap();

        fx.login(Options::default()).await.unwrap();

        assert_eq!(fx.prompts, 2);
        assert!(fx.profile("session").is_some());
    }

    #[tokio::test]
    async fn one_failing_profile_does_not_block_the_others() {
        let mut fx = Fixture::new();
        fx.sts.failures.lock().unwrap().insert(
            ARN_PROD.to_string(),
            StsError::AccessDenied("not allowed".into()),
        );

        let outcome = fx.login(Options::default()).await.unwrap();

        assert!(!outcome.all_succeeded());
        assert_eq!(
            outcome.profiles[0],
            (
                "production".to_string(),
                Err(StsError::AccessDenied("not allowed".into()))
            )
        );
        assert!(outcome.profiles[1].1.is_ok());
        assert_eq!(fx.profile("production"), None);
        assert!(fx.profile("staging").is_some());
        assert!(fx.profile("session").is_some());
    }

    #[tokio::test]
    async fn session_rejected_by_aws_falls_back_to_mfa() {
        let mut fx = Fixture::new();
        fx.login(Options::default()).await.unwrap();
        fx.sts
            .rejected_sessions
            .lock()
            .unwrap()
            .push("AKSESSION1".into());

        let outcome = fx.login(Options::default()).await.unwrap();

        assert_eq!(fx.prompts, 2);
        assert!(outcome.all_succeeded());
        assert!(matches!(outcome.session, SessionOutcome::Renewed { .. }));
        assert_eq!(fx.profile("session").unwrap().access_key_id, "AKSESSION2");
    }

    #[tokio::test]
    async fn selecting_profiles_only_refreshes_those() {
        let mut fx = Fixture::new();

        let outcome = fx
            .login(Options {
                profiles: vec!["staging".into()],
                ..Options::default()
            })
            .await
            .unwrap();

        assert_eq!(outcome.profiles.len(), 1);
        assert_eq!(fx.profile("production"), None);
        let assumed = &fx.sts.calls.lock().unwrap().assumed;
        assert_eq!(assumed.len(), 1);
        assert_eq!(assumed[0].1, ARN_STAGING);
    }

    #[tokio::test]
    async fn unknown_profile_fails_before_any_call() {
        let mut fx = Fixture::new();

        let error = fx
            .login(Options {
                profiles: vec!["nope".into()],
                ..Options::default()
            })
            .await
            .unwrap_err();

        assert!(format!("{error:#}").contains("unknown profile 'nope'"));
        assert_eq!(fx.prompts, 0);
    }

    #[tokio::test]
    async fn rejected_or_malformed_mfa_code_leaves_the_file_untouched() {
        let mut fx = Fixture::new();
        fx.sts.reject_mfa = true;
        let error = fx.login(Options::default()).await.unwrap_err();
        assert!(format!("{error:#}").contains("rejected the MFA code"));

        let mut fx2 = Fixture::new();
        let error = fx2
            .login(Options {
                mfa_code: Some("12345".into()),
                ..Options::default()
            })
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("6 digits"));
        assert_eq!(fx2.mfa_calls(), 0);

        for fixture in [&fx, &fx2] {
            let content = std::fs::read_to_string(&fixture.credentials_path).unwrap();
            assert_eq!(content, CREDENTIALS);
        }
    }
}
