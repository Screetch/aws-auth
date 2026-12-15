//! `aws-auth status`: remaining lifetime of every managed profile, computed
//! from local files only.

use crate::config::Config;
use crate::credentials_file;
use crate::state::{State, format_remaining};

#[derive(Debug, PartialEq)]
pub enum Validity {
    Valid {
        remaining_secs: i64,
    },
    Expired,
    /// Never refreshed by this tool, or missing from the credentials file.
    Unknown,
}

pub struct Line {
    pub profile: String,
    pub is_session: bool,
    pub validity: Validity,
}

pub fn collect(config: &Config, credentials: &str, state: &State, now: i64) -> Vec<Line> {
    let validity = |profile: &str| {
        let Some(entry) = state.get(profile) else {
            return Validity::Unknown;
        };
        if credentials_file::read_profile(credentials, profile).is_none() {
            return Validity::Unknown;
        }
        match entry.expires_at - now {
            remaining_secs if remaining_secs > 0 => Validity::Valid { remaining_secs },
            _ => Validity::Expired,
        }
    };

    let session = &config.mfa.session_profile;
    std::iter::once((session.as_str(), true))
        .chain(config.profiles.iter().map(|p| (p.name.as_str(), false)))
        .map(|(profile, is_session)| Line {
            profile: profile.to_string(),
            is_session,
            validity: validity(profile),
        })
        .collect()
}

pub fn render(lines: &[Line]) -> String {
    let width = lines.iter().map(|l| l.profile.len()).max().unwrap_or(0);
    let mut out = String::new();
    for line in lines {
        let detail = match &line.validity {
            Validity::Valid { remaining_secs } => {
                format!("valid, {} left", format_remaining(*remaining_secs))
            }
            Validity::Expired => "expired".to_string(),
            Validity::Unknown => "unknown (not written by aws-auth)".to_string(),
        };
        let kind = if line.is_session {
            "  (MFA session)"
        } else {
            ""
        };
        out.push_str(&format!("{:width$}  {detail}{kind}\n", line.profile));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::Entry;

    #[test]
    fn reports_valid_expired_and_unknown_profiles() {
        let config = crate::config::parse(
            r#"
            [mfa]
            serial = "arn:aws:iam::111111111111:mfa/phone"
            session_profile = "session"
            [defaults]
            role_name = "Admin"
            [profiles.a]
            account_id = "222222222222"
            [profiles.b]
            account_id = "333333333333"
            [profiles.c]
            account_id = "444444444444"
            "#,
        )
        .unwrap();
        let credentials = "\
[session]\naws_access_key_id = S\naws_secret_access_key = x\n
[a]\naws_access_key_id = A\naws_secret_access_key = x\n
[c]\naws_access_key_id = C\naws_secret_access_key = x\n";
        let mut state = State::default();
        state.set(
            "session",
            Entry {
                expires_at: 1_000 + 7_200,
            },
        );
        state.set("a", Entry { expires_at: 900 });
        // `b` has a date but no credentials, `c` has credentials but no date.
        state.set("b", Entry { expires_at: 5_000 });

        let lines = collect(&config, credentials, &state, 1_000);

        let validities: Vec<_> = lines.iter().map(|l| &l.validity).collect();
        assert_eq!(
            validities,
            [
                &Validity::Valid {
                    remaining_secs: 7_200
                },
                &Validity::Expired,
                &Validity::Unknown,
                &Validity::Unknown,
            ]
        );
        assert!(lines[0].is_session);
        assert!(render(&lines).starts_with("session  valid, 2h 00m left  (MFA session)\n"));
    }
}
