//! TOML configuration: schema, loading and validation.
//!
//! The file only describes topology (MFA device, accounts, roles). It never
//! holds secrets, so it is safe to keep in a dotfiles repository.

use std::collections::BTreeMap;
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;

/// Limits enforced by STS for `GetSessionToken` (IAM users).
const MFA_DURATION: RangeInclusive<i32> = 900..=129_600;
/// Limits enforced by STS for `AssumeRole` when the caller signs with the
/// temporary credentials of an MFA session, which is how this tool always
/// calls it: STS applies its role-chaining cap of one hour, whatever the
/// maximum session duration of the role is.
const ROLE_DURATION: RangeInclusive<i32> = 900..=3_600;
/// Lifetime of the account credentials when the configuration sets none.
pub const DEFAULT_ROLE_DURATION: &str = "1h";

#[derive(Debug, Clone, PartialEq)]
pub struct Config {
    pub mfa: Mfa,
    pub region: Option<String>,
    pub session_name: String,
    pub profiles: Vec<Profile>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Mfa {
    pub serial: String,
    pub source_profile: String,
    pub session_profile: String,
    pub duration_secs: i32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Profile {
    pub name: String,
    pub role_arn: String,
    pub duration_secs: i32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    mfa: RawMfa,
    #[serde(default)]
    defaults: RawDefaults,
    #[serde(default)]
    profiles: BTreeMap<String, RawProfile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMfa {
    serial: String,
    source_profile: Option<String>,
    session_profile: String,
    duration: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawDefaults {
    role_name: Option<String>,
    session_name: Option<String>,
    duration: Option<String>,
    region: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProfile {
    account_id: Option<String>,
    role_name: Option<String>,
    role_arn: Option<String>,
    duration: Option<String>,
}

pub fn home_dir() -> Result<PathBuf> {
    let home = std::env::var_os("HOME").context("HOME is not set")?;
    Ok(PathBuf::from(home))
}

/// `$XDG_CONFIG_HOME/aws-auth/config.toml`, or `~/.config/aws-auth/config.toml`.
pub fn default_path() -> Result<PathBuf> {
    let base = match std::env::var_os("XDG_CONFIG_HOME") {
        Some(dir) if !dir.is_empty() => PathBuf::from(dir),
        _ => home_dir()?.join(".config"),
    };
    Ok(base.join("aws-auth").join("config.toml"))
}

pub fn load(path: &Path) -> Result<Config> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => bail!(
            "no configuration at {}: run `aws-auth init` to create one",
            path.display()
        ),
        Err(err) => return Err(err).with_context(|| format!("cannot read {}", path.display())),
    };
    parse(&text).with_context(|| format!("invalid configuration in {}", path.display()))
}

/// Checks the identifier of an MFA device and returns its AWS partition.
/// AWS refuses anything shorter than 9 characters, which also catches a
/// 6-digit MFA code typed in place of the device.
pub fn check_mfa_serial(serial: &str) -> Result<String> {
    ensure!(!serial.is_empty(), "must not be empty");
    if serial.starts_with("arn:") {
        let (partition, _) = parse_iam_arn(serial, "mfa/").with_context(|| {
            format!("'{serial}' is not an IAM MFA ARN (arn:aws:iam::<account>:mfa/<name>)")
        })?;
        return Ok(partition.to_string());
    }
    ensure!(
        serial.len() >= 9,
        "'{serial}' is too short: expected the ARN of the MFA device \
         (arn:aws:iam::<account>:mfa/<name>) or a hardware serial number, not an MFA code"
    );
    Ok("aws".to_string())
}

pub fn parse(text: &str) -> Result<Config> {
    let raw: RawConfig = toml::from_str(text)?;

    let serial = raw.mfa.serial.trim().to_string();
    let partition = check_mfa_serial(&serial).context("mfa.serial")?;

    let source_profile = raw.mfa.source_profile.unwrap_or_else(|| "default".into());
    let session_profile = raw.mfa.session_profile;
    check_profile_name("mfa.source_profile", &source_profile)?;
    check_profile_name("mfa.session_profile", &session_profile)?;
    ensure!(
        source_profile != session_profile,
        "mfa.session_profile: must differ from mfa.source_profile ('{source_profile}'), \
         otherwise the long-term keys would be overwritten"
    );

    let mfa_duration = duration_field(
        "mfa.duration",
        raw.mfa.duration.as_deref().unwrap_or("12h"),
        MFA_DURATION,
    )?;
    let default_duration = duration_field(
        "defaults.duration",
        raw.defaults
            .duration
            .as_deref()
            .unwrap_or(DEFAULT_ROLE_DURATION),
        ROLE_DURATION,
    )?;

    let session_name = raw
        .defaults
        .session_name
        .unwrap_or_else(|| "aws-auth".into());
    ensure!(
        (2..=64).contains(&session_name.len())
            && session_name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "_+=,.@-".contains(c)),
        "defaults.session_name: '{session_name}' must be 2 to 64 characters among letters, digits and _+=,.@-"
    );

    let region = raw.defaults.region.map(|r| r.trim().to_string());
    if let Some(region) = &region {
        ensure!(!region.is_empty(), "defaults.region: must not be empty");
    }

    let mut profiles = Vec::with_capacity(raw.profiles.len());
    for (name, profile) in raw.profiles {
        let field = |key: &str| format!("profiles.{name}.{key}");
        check_profile_name(&format!("profiles.{name}"), &name)?;
        ensure!(
            name != source_profile && name != session_profile,
            "profiles.{name}: this name is already used by the [mfa] section, \
             its credentials would be overwritten"
        );

        let role_arn = match (profile.role_arn, profile.account_id) {
            (Some(_), Some(_)) => {
                bail!("profiles.{name}: set either account_id or role_arn, not both")
            }
            (Some(arn), None) => {
                ensure!(
                    profile.role_name.is_none(),
                    "profiles.{name}: role_name has no effect when role_arn is set"
                );
                parse_iam_arn(&arn, "role/").with_context(|| {
                    format!(
                        "{}: '{arn}' is not an IAM role ARN (arn:aws:iam::<account>:role/<name>)",
                        field("role_arn")
                    )
                })?;
                arn
            }
            (None, Some(account_id)) => {
                ensure!(
                    is_account_id(&account_id),
                    "{}: '{account_id}' must be 12 digits",
                    field("account_id")
                );
                let role_name = profile
                    .role_name
                    .or_else(|| raw.defaults.role_name.clone())
                    .with_context(|| {
                        format!("profiles.{name}: no role_name here and no defaults.role_name")
                    })?;
                ensure!(
                    !role_name.trim().is_empty(),
                    "{}: must not be empty",
                    field("role_name")
                );
                format!("arn:{partition}:iam::{account_id}:role/{role_name}")
            }
            (None, None) => bail!("profiles.{name}: needs account_id or role_arn"),
        };

        let duration_secs = match profile.duration.as_deref() {
            Some(value) => duration_field(&field("duration"), value, ROLE_DURATION)?,
            None => default_duration,
        };

        profiles.push(Profile {
            name,
            role_arn,
            duration_secs,
        });
    }
    ensure!(
        !profiles.is_empty(),
        "profiles: define at least one profile"
    );

    Ok(Config {
        mfa: Mfa {
            serial,
            source_profile,
            session_profile,
            duration_secs: mfa_duration,
        },
        region,
        session_name,
        profiles,
    })
}

/// Parses durations such as `12h`, `45m`, `90s` or `1h30m` into seconds.
pub fn parse_duration(input: &str) -> Result<i32> {
    let text = input.trim();
    ensure!(!text.is_empty(), "duration is empty");
    let mut total: i64 = 0;
    let mut digits = String::new();
    for c in text.chars() {
        if c.is_ascii_digit() {
            digits.push(c);
            continue;
        }
        let unit = match c {
            'h' => 3600,
            'm' => 60,
            's' => 1,
            _ => bail!("invalid duration '{input}': unexpected '{c}' (examples: 12h, 45m, 1h30m)"),
        };
        ensure!(
            !digits.is_empty(),
            "invalid duration '{input}': missing number before '{c}'"
        );
        let amount: i64 = digits
            .parse()
            .with_context(|| format!("invalid duration '{input}': number too large"))?;
        total = amount
            .checked_mul(unit)
            .and_then(|secs| total.checked_add(secs))
            .with_context(|| format!("invalid duration '{input}': too large"))?;
        digits.clear();
    }
    ensure!(
        digits.is_empty(),
        "invalid duration '{input}': missing unit (h, m or s)"
    );
    i32::try_from(total).with_context(|| format!("invalid duration '{input}': too large"))
}

fn duration_field(field: &str, value: &str, allowed: RangeInclusive<i32>) -> Result<i32> {
    let secs = parse_duration(value).with_context(|| field.to_string())?;
    ensure!(
        allowed.contains(&secs),
        "{field}: '{value}' is outside what AWS accepts ({} to {})",
        format_secs(*allowed.start()),
        format_secs(*allowed.end())
    );
    Ok(secs)
}

fn format_secs(secs: i32) -> String {
    if secs % 3600 == 0 {
        format!("{}h", secs / 3600)
    } else {
        format!("{}m", secs / 60)
    }
}

pub fn is_account_id(value: &str) -> bool {
    value.len() == 12 && value.bytes().all(|b| b.is_ascii_digit())
}

/// Checks `arn:<partition>:iam::<account>:<resource_prefix><name>` and returns
/// the partition and account id.
fn parse_iam_arn<'a>(arn: &'a str, resource_prefix: &str) -> Result<(&'a str, &'a str)> {
    let parts: Vec<&str> = arn.splitn(6, ':').collect();
    let [prefix, partition, service, region, account, resource] = parts[..] else {
        bail!("wrong number of ':' separated fields");
    };
    ensure!(
        prefix == "arn" && !partition.is_empty(),
        "must start with arn:<partition>:"
    );
    ensure!(service == "iam" && region.is_empty(), "must be an iam ARN");
    ensure!(is_account_id(account), "account id must be 12 digits");
    let name = resource
        .strip_prefix(resource_prefix)
        .with_context(|| format!("resource must start with '{resource_prefix}'"))?;
    ensure!(!name.is_empty(), "resource name is empty");
    Ok((partition, account))
}

pub fn check_profile_name(field: &str, name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && !name
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || c == '[' || c == ']'),
        "{field}: '{name}' is not a valid profile name (no spaces or brackets)"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID: &str = r#"
        [mfa]
        serial = "arn:aws:iam::111111111111:mfa/phone"
        session_profile = "session"

        [defaults]
        role_name = "Admin"

        [profiles.staging]
        account_id = "222222222222"

        [profiles.custom]
        role_arn = "arn:aws:iam::333333333333:role/path/ReadOnly"
        duration = "30m"
    "#;

    fn error_of(text: &str) -> String {
        format!("{:#}", parse(text).unwrap_err())
    }

    #[test]
    fn resolves_defaults_and_overrides() {
        let config = parse(VALID).unwrap();
        assert_eq!(config.mfa.source_profile, "default");
        assert_eq!(config.mfa.duration_secs, 12 * 3600);
        assert_eq!(config.session_name, "aws-auth");
        assert_eq!(config.region, None);
        assert_eq!(
            config.profiles,
            vec![
                Profile {
                    name: "custom".into(),
                    role_arn: "arn:aws:iam::333333333333:role/path/ReadOnly".into(),
                    duration_secs: 1800,
                },
                Profile {
                    name: "staging".into(),
                    role_arn: "arn:aws:iam::222222222222:role/Admin".into(),
                    duration_secs: 3600,
                },
            ]
        );
    }

    #[test]
    fn rejects_unknown_fields() {
        let text = VALID.replace("session_profile", "sesion_profile");
        assert!(error_of(&text).contains("sesion_profile"));
    }

    #[test]
    fn rejects_malformed_role_arn() {
        let text = VALID.replace(
            "arn:aws:iam::333333333333:role/path/ReadOnly",
            "arn:aws:iam::33:role/x",
        );
        let error = error_of(&text);
        assert!(error.contains("profiles.custom.role_arn"), "{error}");
    }

    #[test]
    fn rejects_bad_account_id() {
        let error = error_of(&VALID.replace("222222222222", "2222"));
        assert!(error.contains("profiles.staging.account_id"), "{error}");
    }

    #[test]
    fn rejects_profile_that_would_overwrite_long_term_keys() {
        let error = error_of(&VALID.replace("[profiles.staging]", "[profiles.default]"));
        assert!(error.contains("profiles.default"), "{error}");
        let error = error_of(&VALID.replace("\"session\"", "\"default\""));
        assert!(error.contains("mfa.session_profile"), "{error}");
    }

    #[test]
    fn rejects_account_id_together_with_role_arn() {
        let text = format!("{VALID}\naccount_id = \"444444444444\"\n");
        assert!(error_of(&text).contains("not both"));
    }

    #[test]
    fn rejects_durations_outside_aws_limits() {
        let error = error_of(&VALID.replace("\"30m\"", "\"2h\""));
        assert!(error.contains("profiles.custom.duration"), "{error}");
    }

    #[test]
    fn rejects_an_mfa_code_given_as_the_device() {
        let error = check_mfa_serial("031051").unwrap_err();
        assert!(format!("{error:#}").contains("not an MFA code"));
        assert!(check_mfa_serial("arn:aws:iam::111111111111:role/x").is_err());
        assert_eq!(check_mfa_serial("GAHT12345678").unwrap(), "aws");
        assert_eq!(
            check_mfa_serial("arn:aws:iam::111111111111:mfa/phone").unwrap(),
            "aws"
        );
    }

    #[test]
    fn parses_durations() {
        assert_eq!(parse_duration("12h").unwrap(), 43_200);
        assert_eq!(parse_duration("45m").unwrap(), 2_700);
        assert_eq!(parse_duration("1h30m").unwrap(), 5_400);
        assert_eq!(parse_duration("90s").unwrap(), 90);
        for bad in ["", "12", "h", "1d", "1h30", "99999999999999999999h"] {
            assert!(parse_duration(bad).is_err(), "{bad:?} should be rejected");
        }
    }
}
