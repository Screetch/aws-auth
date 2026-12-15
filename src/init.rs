//! `aws-auth init`: interactive wizard that writes the configuration file.

use std::io::{BufRead, Write};

use anyhow::{Result, bail};

use crate::config;

/// Asks the questions on `output`, reads the answers from `input`, and returns
/// the text of a configuration file that is known to pass validation.
pub fn run_wizard(input: &mut impl BufRead, output: &mut impl Write) -> Result<String> {
    writeln!(
        output,
        "This creates the aws-auth configuration. No secret is stored in it.\n"
    )?;

    let serial = ask(
        input,
        output,
        "MFA device ARN (arn:aws:iam::<account>:mfa/<name>)",
        None,
        |value| config::check_mfa_serial(value).map(|_| ()),
    )?;
    let source_profile = ask(
        input,
        output,
        "Profile holding your long-term keys",
        Some("default"),
        |value| config::check_profile_name("profile", value),
    )?;
    let session_profile = ask(
        input,
        output,
        "Profile that receives the MFA session",
        Some("mfa-session"),
        |value| {
            config::check_profile_name("profile", value)?;
            if value == source_profile {
                bail!("must differ from the long-term profile");
            }
            Ok(())
        },
    )?;
    let role_name = ask(
        input,
        output,
        "Role to assume in each account",
        Some("OrganizationAccountAccessRole"),
        |_| Ok(()),
    )?;

    writeln!(
        output,
        "\nNow the accounts. Leave the profile name empty when done."
    )?;
    let mut profiles: Vec<(String, String)> = Vec::new();
    loop {
        let name = ask_optional(input, output, "Profile name", |value| {
            config::check_profile_name("profile", value)?;
            if value == source_profile || value == session_profile {
                bail!("this name is already used for the MFA profiles");
            }
            if profiles.iter().any(|(existing, _)| existing == value) {
                bail!("this profile was already added");
            }
            Ok(())
        })?;
        let Some(name) = name else {
            if profiles.is_empty() {
                writeln!(output, "  at least one profile is needed")?;
                continue;
            }
            break;
        };
        let account_id = ask(
            input,
            output,
            "  AWS account id (12 digits)",
            None,
            |value| {
                if !config::is_account_id(value) {
                    bail!("expected 12 digits");
                }
                Ok(())
            },
        )?;
        profiles.push((name, account_id));
    }

    let mut text = format!(
        "[mfa]\nserial = {}\nsource_profile = {}\nsession_profile = {}\nduration = \"12h\"\n\n\
         [defaults]\nrole_name = {}\nsession_name = \"aws-auth\"\nduration = {}\n",
        quote(&serial),
        quote(&source_profile),
        quote(&session_profile),
        quote(&role_name),
        quote(config::DEFAULT_ROLE_DURATION),
    );
    for (name, account_id) in &profiles {
        text.push_str(&format!(
            "\n[profiles.{}]\naccount_id = {}\n",
            quote(name),
            quote(account_id)
        ));
    }
    config::parse(&text)?;
    Ok(text)
}

fn quote(value: &str) -> String {
    toml::Value::String(value.to_string()).to_string()
}

fn ask(
    input: &mut impl BufRead,
    output: &mut impl Write,
    question: &str,
    default: Option<&str>,
    validate: impl Fn(&str) -> Result<()>,
) -> Result<String> {
    loop {
        match default {
            Some(default) => write!(output, "{question} [{default}]: ")?,
            None => write!(output, "{question}: ")?,
        }
        output.flush()?;
        let answer = match (read_answer(input)?, default) {
            (Some(answer), _) => answer,
            (None, Some(default)) => default.to_string(),
            (None, None) => {
                writeln!(output, "  a value is required")?;
                continue;
            }
        };
        match validate(&answer) {
            Ok(()) => return Ok(answer),
            Err(error) => writeln!(output, "  {error}")?,
        }
    }
}

fn ask_optional(
    input: &mut impl BufRead,
    output: &mut impl Write,
    question: &str,
    validate: impl Fn(&str) -> Result<()>,
) -> Result<Option<String>> {
    loop {
        write!(output, "{question}: ")?;
        output.flush()?;
        let Some(answer) = read_answer(input)? else {
            return Ok(None);
        };
        match validate(&answer) {
            Ok(()) => return Ok(Some(answer)),
            Err(error) => writeln!(output, "  {error}")?,
        }
    }
}

/// One trimmed line, `None` when it is empty. Fails at end of input so that a
/// closed stdin cannot loop forever.
fn read_answer(input: &mut impl BufRead) -> Result<Option<String>> {
    let mut line = String::new();
    if input.read_line(&mut line)? == 0 {
        bail!("input ended before the configuration was complete");
    }
    let answer = line.trim();
    Ok((!answer.is_empty()).then(|| answer.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wizard(answers: &str) -> Result<String> {
        run_wizard(&mut answers.as_bytes(), &mut Vec::new())
    }

    #[test]
    fn generates_a_valid_configuration() {
        let text = wizard(
            "arn:aws:iam::111111111111:mfa/phone\n\nsession\n\n\
             production\n222222222222\nstaging\n333333333333\n\n",
        )
        .unwrap();

        let config = config::parse(&text).unwrap();
        assert_eq!(config.mfa.source_profile, "default");
        assert_eq!(config.mfa.session_profile, "session");
        assert_eq!(config.profiles.len(), 2);
        assert_eq!(
            config.profiles[0].role_arn,
            "arn:aws:iam::222222222222:role/OrganizationAccountAccessRole"
        );
    }

    #[test]
    fn asks_again_after_an_invalid_answer() {
        let text = wizard(
            "\n031051\narn:aws:iam::111111111111:mfa/phone\n\ndefault\nsession\nAdmin\n\
             \nprod\nnot-an-id\n222222222222\nprod\n\n",
        )
        .unwrap();

        let config = config::parse(&text).unwrap();
        assert_eq!(config.profiles.len(), 1);
        assert_eq!(
            config.profiles[0].role_arn,
            "arn:aws:iam::222222222222:role/Admin"
        );
    }

    #[test]
    fn fails_cleanly_when_input_ends_early() {
        assert!(wizard("arn:aws:iam::111111111111:mfa/phone\n").is_err());
    }
}
