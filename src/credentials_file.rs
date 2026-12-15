//! Reads and edits the AWS shared credentials file.
//!
//! The editor only rewrites the three credential keys of the sections it is
//! asked to update. Every other line (other profiles, comments, blank lines)
//! is kept byte for byte, and the file is replaced atomically.

use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

const ACCESS_KEY_ID: &str = "aws_access_key_id";
const SECRET_ACCESS_KEY: &str = "aws_secret_access_key";
const SESSION_TOKEN: &str = "aws_session_token";
const KEYS: [&str; 3] = [ACCESS_KEY_ID, SECRET_ACCESS_KEY, SESSION_TOKEN];

#[derive(Clone, PartialEq)]
pub struct ProfileCredentials {
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: Option<String>,
}

impl fmt::Debug for ProfileCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProfileCredentials")
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"<redacted>")
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

/// `$AWS_SHARED_CREDENTIALS_FILE`, or `~/.aws/credentials`.
pub fn default_path() -> Result<PathBuf> {
    match std::env::var_os("AWS_SHARED_CREDENTIALS_FILE") {
        Some(path) if !path.is_empty() => Ok(PathBuf::from(path)),
        _ => Ok(crate::config::home_dir()?.join(".aws").join("credentials")),
    }
}

pub fn read(path: &Path) -> Result<String> {
    std::fs::read_to_string(path)
        .with_context(|| format!("cannot read credentials file {}", path.display()))
}

fn section_name(line: &str) -> Option<&str> {
    line.trim()
        .strip_prefix('[')?
        .strip_suffix(']')
        .map(str::trim)
}

fn key_value(line: &str) -> Option<(String, &str)> {
    let text = line.trim();
    if text.is_empty() || text.starts_with('#') || text.starts_with(';') {
        return None;
    }
    let (key, value) = text.split_once('=')?;
    Some((key.trim().to_ascii_lowercase(), value.trim()))
}

fn line_ending(line: &str) -> &str {
    if line.ends_with("\r\n") {
        "\r\n"
    } else if line.ends_with('\n') {
        "\n"
    } else {
        ""
    }
}

/// Returns the credentials stored in the first `[profile]` section, if it has
/// at least an access key and a secret key.
pub fn read_profile(content: &str, profile: &str) -> Option<ProfileCredentials> {
    let mut values: [Option<String>; 3] = [None, None, None];
    let mut inside = false;
    let mut found = false;
    for line in content.lines() {
        if let Some(name) = section_name(line) {
            if found {
                break;
            }
            inside = name == profile;
            found = inside;
            continue;
        }
        if !inside {
            continue;
        }
        if let Some((key, value)) = key_value(line)
            && let Some(index) = KEYS.iter().position(|k| *k == key)
            && values[index].is_none()
        {
            values[index] = Some(value.to_string());
        }
    }
    let [access_key_id, secret_access_key, session_token] = values;
    Some(ProfileCredentials {
        access_key_id: access_key_id?,
        secret_access_key: secret_access_key?,
        session_token,
    })
}

/// Returns `content` with every profile in `updates` set to its new credentials.
pub fn apply(content: &str, updates: &[(String, ProfileCredentials)]) -> String {
    updates
        .iter()
        .fold(content.to_string(), |text, (profile, credentials)| {
            let keys = [
                (ACCESS_KEY_ID, Some(credentials.access_key_id.as_str())),
                (
                    SECRET_ACCESS_KEY,
                    Some(credentials.secret_access_key.as_str()),
                ),
                (SESSION_TOKEN, credentials.session_token.as_deref()),
            ];
            set_keys(&text, profile, &keys)
        })
}

/// Returns `content` with the given keys of `[section]` set (`Some`) or
/// removed (`None`). The section is appended when missing. Every other line
/// is kept as it is.
fn set_keys(content: &str, section: &str, keys: &[(&str, Option<&str>)]) -> String {
    let lines: Vec<&str> = content.split_inclusive('\n').collect();

    let Some(start) = lines.iter().position(|l| section_name(l) == Some(section)) else {
        if keys.iter().all(|(_, value)| value.is_none()) {
            return content.to_string();
        }
        let mut out = content.to_string();
        if !out.is_empty() {
            if !out.ends_with('\n') {
                out.push('\n');
            }
            if !out.ends_with("\n\n") {
                out.push('\n');
            }
        }
        out.push_str(&format!("[{section}]\n"));
        for (key, value) in keys {
            if let Some(value) = value {
                out.push_str(&format!("{key} = {value}\n"));
            }
        }
        return out;
    };
    let end = lines[start + 1..]
        .iter()
        .position(|l| section_name(l).is_some())
        .map_or(lines.len(), |offset| start + 1 + offset);

    // Header line followed by the section body.
    let mut body: Vec<String> = vec![lines[start].to_string()];
    let mut handled = vec![false; keys.len()];
    for line in &lines[start + 1..end] {
        let managed =
            key_value(line).and_then(|(found, _)| keys.iter().position(|(key, _)| *key == found));
        match managed {
            // First occurrence of a managed key: replace it in place, or drop
            // it when there is no new value for it.
            Some(index) if !handled[index] => {
                handled[index] = true;
                let (key, value) = keys[index];
                if let Some(value) = value {
                    body.push(format!("{key} = {value}{}", line_ending(line)));
                }
            }
            // Duplicate of a managed key: drop it.
            Some(_) => {}
            None => body.push(line.to_string()),
        }
    }

    let missing: Vec<String> = keys
        .iter()
        .zip(&handled)
        .filter(|(_, handled)| !**handled)
        .filter_map(|((key, value), _)| value.map(|value| format!("{key} = {value}\n")))
        .collect();
    if !missing.is_empty() {
        // Insert after the last non-blank line so that the blank lines
        // separating this section from the next one stay where they are.
        let at = body
            .iter()
            .rposition(|l| !l.trim().is_empty())
            .map_or(1, |index| index + 1);
        if !body[at - 1].ends_with('\n') {
            body[at - 1].push('\n');
        }
        body.splice(at..at, missing);
    }

    let mut out = String::with_capacity(content.len() + 256);
    out.extend(lines[..start].iter().copied());
    out.extend(body.iter().map(String::as_str));
    out.extend(lines[end..].iter().copied());
    out
}

/// Replaces `path` with `content` through a temporary file in the same
/// directory and a rename, so a crash never leaves a truncated file. The
/// result is readable by the owner only. A symlinked `path` keeps its link.
pub fn write_atomic(path: &Path, content: &str) -> Result<()> {
    let target = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let dir = target
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;

    let write = || -> std::io::Result<()> {
        let mut file = tempfile::NamedTempFile::new_in(dir)?;
        file.write_all(content.as_bytes())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.as_file()
                .set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        file.as_file().sync_all()?;
        file.persist(&target).map_err(|err| err.error)?;
        Ok(())
    };
    write().with_context(|| format!("cannot write {}", target.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn credentials(suffix: &str, token: bool) -> ProfileCredentials {
        ProfileCredentials {
            access_key_id: format!("AK{suffix}"),
            secret_access_key: format!("SK{suffix}"),
            session_token: token.then(|| format!("TK{suffix}")),
        }
    }

    const FILE: &str = "\
# long-term keys
[default]
aws_access_key_id = AKOLD
aws_secret_access_key = SKOLD

[staging]
aws_access_key_id = AKSTG
aws_secret_access_key = SKSTG
aws_session_token = TKSTG
region = eu-central-1

[other]
aws_access_key_id = AKOTHER
aws_secret_access_key = SK=WITH=EQUALS
";

    #[test]
    fn reads_a_profile() {
        assert_eq!(
            read_profile(FILE, "staging"),
            Some(credentials("STG", true))
        );
        assert_eq!(
            read_profile(FILE, "default"),
            Some(credentials("OLD", false))
        );
        assert_eq!(
            read_profile(FILE, "other").unwrap().secret_access_key,
            "SK=WITH=EQUALS"
        );
        assert_eq!(read_profile(FILE, "missing"), None);
    }

    #[test]
    fn updates_only_the_managed_keys_of_the_target_section() {
        let out = apply(FILE, &[("staging".into(), credentials("NEW", true))]);
        assert_eq!(
            out,
            FILE.replace("AKSTG", "AKNEW")
                .replace("SKSTG", "SKNEW")
                .replace("TKSTG", "TKNEW")
        );
    }

    #[test]
    fn adds_missing_keys_inside_the_section() {
        let out = apply(FILE, &[("default".into(), credentials("NEW", true))]);
        assert!(out.contains(
            "[default]\naws_access_key_id = AKNEW\naws_secret_access_key = SKNEW\naws_session_token = TKNEW\n\n[staging]\n"
        ));
        assert!(out.starts_with("# long-term keys\n"));
    }

    #[test]
    fn removes_a_stale_session_token() {
        let out = apply(FILE, &[("staging".into(), credentials("NEW", false))]);
        assert_eq!(
            read_profile(&out, "staging"),
            Some(credentials("NEW", false))
        );
        assert!(out.contains("region = eu-central-1\n"));
    }

    #[test]
    fn appends_a_new_section() {
        let out = apply(FILE, &[("fresh".into(), credentials("NEW", true))]);
        assert!(out.starts_with(FILE));
        assert!(out.ends_with(
            "\n\n[fresh]\naws_access_key_id = AKNEW\naws_secret_access_key = SKNEW\naws_session_token = TKNEW\n"
        ));
    }

    #[test]
    fn handles_empty_files_and_missing_final_newline() {
        let out = apply("", &[("a".into(), credentials("A", false))]);
        assert_eq!(
            out,
            "[a]\naws_access_key_id = AKA\naws_secret_access_key = SKA\n"
        );

        let out = apply(
            "[a]\naws_access_key_id = OLD",
            &[("a".into(), credentials("A", true))],
        );
        assert_eq!(read_profile(&out, "a"), Some(credentials("A", true)));

        let out = apply("[a]", &[("a".into(), credentials("A", true))]);
        assert_eq!(read_profile(&out, "a"), Some(credentials("A", true)));
    }

    #[test]
    fn leaves_unrelated_sections_byte_for_byte() {
        let updates = [
            ("staging".to_string(), credentials("NEW", true)),
            ("fresh".to_string(), credentials("F", true)),
        ];
        let out = apply(FILE, &updates);
        let other =
            "[other]\naws_access_key_id = AKOTHER\naws_secret_access_key = SK=WITH=EQUALS\n";
        assert!(out.contains(other));
        assert_eq!(read_profile(&out, "default"), read_profile(FILE, "default"));
    }

    #[test]
    fn collapses_duplicate_keys() {
        let content =
            "[a]\naws_access_key_id = ONE\naws_access_key_id = TWO\naws_secret_access_key = S\n";
        let out = apply(content, &[("a".into(), credentials("A", false))]);
        assert_eq!(
            out,
            "[a]\naws_access_key_id = AKA\naws_secret_access_key = SKA\n"
        );
    }

    #[cfg(unix)]
    #[test]
    fn writes_atomically_with_owner_only_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("credentials");
        std::fs::write(&path, "old").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

        write_atomic(&path, "new").unwrap();

        assert_eq!(std::fs::read_to_string(&path).unwrap(), "new");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn keeps_the_original_when_the_write_fails() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("credentials");
        std::fs::write(&path, "old").unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o555)).unwrap();

        let result = write_atomic(&path, "new");

        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(result.is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "old");
    }

    #[cfg(unix)]
    #[test]
    fn writes_through_a_symlink_without_replacing_it() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        let link = dir.path().join("link");
        std::fs::write(&real, "old").unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();

        write_atomic(&link, "new").unwrap();

        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(std::fs::read_to_string(&real).unwrap(), "new");
    }

    #[test]
    fn debug_output_hides_secrets() {
        let debug = format!("{:?}", credentials("X", true));
        assert!(!debug.contains("SKX") && !debug.contains("TKX"), "{debug}");
    }
}
