//! Command line definition.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "aws-auth",
    version,
    about = "Authenticate to AWS with one MFA code and refresh every account profile",
    long_about = "Opens an MFA session with your long-term keys, assumes the configured role in \
                  every account, and writes the temporary credentials to the AWS credentials \
                  file.\n\nThe MFA session is reused while it is valid, so running aws-auth \
                  again refreshes the account profiles without asking for a new code."
)]
pub struct Cli {
    /// Configuration file [default: ~/.config/aws-auth/config.toml]
    #[arg(long, global = true, value_name = "PATH")]
    pub config: Option<PathBuf>,

    /// Print the files and region in use and why MFA is requested
    #[arg(short, long, global = true)]
    pub verbose: bool,

    #[command(flatten)]
    pub login: LoginFlags,

    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Args, Clone, Default)]
pub struct LoginFlags {
    /// MFA code to use instead of being prompted (forces a new MFA session)
    #[arg(short = 'm', long = "mfa-token", value_name = "CODE")]
    pub mfa_token: Option<String>,

    /// Open a new MFA session even if the current one is still valid
    #[arg(long)]
    pub force_mfa: bool,
}

#[derive(Subcommand)]
pub enum Command {
    /// Refresh credentials (default when no command is given)
    Login {
        /// Profiles to refresh [default: all configured profiles]
        #[arg(value_name = "PROFILE")]
        profiles: Vec<String>,

        #[command(flatten)]
        flags: LoginFlags,
    },
    /// Show how long each profile stays valid, without calling AWS
    Status,
    /// Open the AWS web console signed in as a profile
    Console {
        /// Profile to open the console for
        #[arg(value_name = "PROFILE")]
        profile: String,

        /// Print the sign-in URL instead of opening the browser
        #[arg(long)]
        print_url: bool,
    },
    /// Create the configuration file interactively
    Init {
        /// Overwrite an existing configuration file
        #[arg(long)]
        force: bool,
    },
    /// Inspect the configuration file
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// Print a shell completion script
    Completions { shell: clap_complete::Shell },
}

#[derive(Subcommand)]
pub enum ConfigAction {
    /// Validate the configuration and print how it resolves
    Check,
    /// Print the path of the configuration file
    Path,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("aws-auth").chain(args.iter().copied()))
    }

    #[test]
    fn definition_is_consistent() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }

    #[test]
    fn bare_invocation_is_a_login_with_optional_code() {
        let cli = parse(&["-m", "123456"]).unwrap();
        assert!(cli.command.is_none());
        assert_eq!(cli.login.mfa_token.as_deref(), Some("123456"));

        let cli = parse(&["--force-mfa", "-v"]).unwrap();
        assert!(cli.login.force_mfa && cli.verbose);
    }

    #[test]
    fn login_takes_profiles_and_global_flags() {
        let cli = parse(&[
            "login",
            "staging",
            "production",
            "-m",
            "123456",
            "--config",
            "/tmp/c.toml",
        ])
        .unwrap();
        let Some(Command::Login { profiles, flags }) = cli.command else {
            panic!("expected login");
        };
        assert_eq!(profiles, ["staging", "production"]);
        assert_eq!(flags.mfa_token.as_deref(), Some("123456"));
        assert_eq!(cli.config, Some(PathBuf::from("/tmp/c.toml")));
    }

    #[test]
    fn global_flags_are_accepted_before_a_command() {
        let cli = parse(&["--config", "/tmp/c.toml", "-v", "status"]).unwrap();
        assert!(matches!(cli.command, Some(Command::Status)));
        assert_eq!(cli.config, Some(PathBuf::from("/tmp/c.toml")));
        assert!(cli.verbose);
    }

    #[test]
    fn other_commands_parse() {
        assert!(matches!(
            parse(&["status"]).unwrap().command,
            Some(Command::Status)
        ));
        assert!(matches!(
            parse(&["init", "--force"]).unwrap().command,
            Some(Command::Init { force: true })
        ));
        assert!(matches!(
            parse(&["config", "check"]).unwrap().command,
            Some(Command::Config {
                action: ConfigAction::Check
            })
        ));
        assert!(matches!(
            parse(&["console", "staging", "--print-url"]).unwrap().command,
            Some(Command::Console { profile, print_url: true }) if profile == "staging"
        ));
        assert!(parse(&["console"]).is_err(), "console needs a profile");
        assert!(parse(&["completions", "zsh"]).is_ok());
        assert!(parse(&["nonsense"]).is_err());
    }
}
