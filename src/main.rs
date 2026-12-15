mod cli;
mod config;
mod console;
mod credentials_file;
mod init;
mod login;
mod state;
mod status;
mod sts;

use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, bail, ensure};
use clap::{CommandFactory, Parser};

use cli::{Cli, Command, ConfigAction, LoginFlags};
use login::{Outcome, SessionOutcome};
use state::format_remaining;

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli).await {
        Ok(code) => code,
        Err(error) => {
            eprintln!("error: {error:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<ExitCode> {
    let config_path = match cli.config {
        Some(path) => path,
        None => config::default_path()?,
    };

    // The login flags are accepted before `login` too, but make no sense
    // with any other command.
    let top = cli.login;
    ensure!(
        matches!(cli.command, None | Some(Command::Login { .. }))
            || (top.mfa_token.is_none() && !top.force_mfa),
        "--mfa-token and --force-mfa only apply to login"
    );

    match cli.command {
        None => run_login(&config_path, Vec::new(), top, cli.verbose).await,
        Some(Command::Console { profile, print_url }) => {
            run_console(&config_path, profile, print_url, cli.verbose).await
        }
        Some(Command::Login { profiles, flags }) => {
            let flags = LoginFlags {
                mfa_token: flags.mfa_token.or(top.mfa_token),
                force_mfa: flags.force_mfa || top.force_mfa,
            };
            run_login(&config_path, profiles, flags, cli.verbose).await
        }
        Some(Command::Status) => {
            let config = config::load(&config_path)?;
            let credentials = credentials_file::read(&credentials_file::default_path()?)?;
            let state = state::State::load(&state::default_path()?);
            let lines = status::collect(&config, &credentials, &state, state::now());
            print!("{}", status::render(&lines));
            Ok(ExitCode::SUCCESS)
        }
        Some(Command::Init { force }) => {
            run_init(&config_path, force)?;
            Ok(ExitCode::SUCCESS)
        }
        Some(Command::Config {
            action: ConfigAction::Path,
        }) => {
            println!("{}", config_path.display());
            Ok(ExitCode::SUCCESS)
        }
        Some(Command::Config {
            action: ConfigAction::Check,
        }) => {
            let config = config::load(&config_path)?;
            print_config(&config_path, &config);
            Ok(ExitCode::SUCCESS)
        }
        Some(Command::Completions { shell }) => {
            clap_complete::generate(
                shell,
                &mut Cli::command(),
                "aws-auth",
                &mut std::io::stdout(),
            );
            Ok(ExitCode::SUCCESS)
        }
    }
}

/// What a refresh leaves behind for the commands built on top of it.
struct Refreshed {
    credentials_path: PathBuf,
    region: String,
    outcome: Outcome,
}

/// Refreshes `profiles` (all of them when empty). With `quiet`, only failures
/// are reported, so that stdout stays free for the caller.
async fn refresh(
    config_path: &Path,
    profiles: Vec<String>,
    flags: LoginFlags,
    verbose: bool,
    quiet: bool,
) -> Result<Refreshed> {
    let config = config::load(config_path)?;
    let credentials_path = credentials_file::default_path()?;
    let state_path = state::default_path()?;
    let sts = sts::SdkSts::new(config.region.as_deref(), &config.mfa.source_profile).await;
    let region = sts.region().to_string();

    if verbose {
        eprintln!("config:      {}", config_path.display());
        eprintln!("credentials: {}", credentials_path.display());
        eprintln!("state:       {}", state_path.display());
        eprintln!("region:      {region}");
    }

    let now = state::now();
    let env = login::Env {
        config: &config,
        credentials_path: &credentials_path,
        state_path: &state_path,
        now,
    };
    let options = login::Options {
        profiles,
        mfa_code: flags.mfa_token,
        force_mfa: flags.force_mfa,
    };
    let serial = config.mfa.serial.clone();
    let mut prompt = move || prompt_mfa_code(&serial);

    let outcome = login::login(&env, &sts, options, &mut prompt).await?;
    if quiet {
        for (name, result) in &outcome.profiles {
            if let Err(error) = result {
                eprintln!("{name}  FAILED: {error}");
            }
        }
    } else {
        print_outcome(&outcome, &config.mfa.session_profile, now, verbose);
    }

    Ok(Refreshed {
        credentials_path,
        region,
        outcome,
    })
}

async fn run_login(
    config_path: &Path,
    profiles: Vec<String>,
    flags: LoginFlags,
    verbose: bool,
) -> Result<ExitCode> {
    let refreshed = refresh(config_path, profiles, flags, verbose, false).await?;
    Ok(if refreshed.outcome.all_succeeded() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

/// Refreshes the profile first so that the console session gets a full hour,
/// then signs the browser in with those credentials.
async fn run_console(
    config_path: &Path,
    profile: String,
    print_url: bool,
    verbose: bool,
) -> Result<ExitCode> {
    let refreshed = refresh(
        config_path,
        vec![profile.clone()],
        LoginFlags::default(),
        verbose,
        true,
    )
    .await?;
    ensure!(
        refreshed.outcome.all_succeeded(),
        "cannot open the console: profile '{profile}' could not be refreshed"
    );

    let content = credentials_file::read(&refreshed.credentials_path)?;
    let credentials = credentials_file::read_profile(&content, &profile)
        .with_context(|| format!("profile [{profile}] is missing from the credentials file"))?;
    let destination = console::destination(&refreshed.region);
    let url = tokio::task::spawn_blocking(move || console::signin_url(&credentials, &destination))
        .await
        .context("sign-in task failed")??;

    if print_url {
        println!("{url}");
    } else {
        console::open_in_browser(&url)?;
        println!("Opened the AWS console for {profile} in your browser.");
    }
    Ok(ExitCode::SUCCESS)
}

fn prompt_mfa_code(serial: &str) -> Result<String> {
    let stdin = std::io::stdin();
    ensure!(
        stdin.is_terminal(),
        "an MFA code is needed but stdin is not a terminal: pass it with --mfa-token"
    );
    loop {
        eprint!("MFA code for {serial}: ");
        std::io::stderr().flush().ok();
        let mut line = String::new();
        if stdin
            .read_line(&mut line)
            .context("cannot read the MFA code")?
            == 0
        {
            bail!("no MFA code entered");
        }
        let code = line.trim();
        if login::is_valid_mfa_code(code) {
            return Ok(code.to_string());
        }
        eprintln!("The code must be exactly 6 digits.");
    }
}

fn print_outcome(outcome: &Outcome, session_profile: &str, now: i64, verbose: bool) {
    let width = outcome
        .profiles
        .iter()
        .map(|(name, _)| name.len())
        .chain([session_profile.len()])
        .max()
        .unwrap_or(0);

    match &outcome.session {
        SessionOutcome::Reused { expires_at } => println!(
            "{session_profile:width$}  MFA session reused, {} left",
            format_remaining(expires_at - now)
        ),
        SessionOutcome::Renewed { expires_at, reason } => {
            println!(
                "{session_profile:width$}  MFA session renewed, valid for {}",
                format_remaining(expires_at - now)
            );
            if verbose {
                eprintln!("MFA was needed: {reason}");
            }
        }
    }
    for (name, result) in &outcome.profiles {
        match result {
            Ok(expires_at) => println!(
                "{name:width$}  ok, valid for {}",
                format_remaining(expires_at - now)
            ),
            Err(error) => {
                // stdout is flushed first so the lines stay in order.
                std::io::stdout().flush().ok();
                eprintln!("{name:width$}  FAILED: {error}");
            }
        }
    }
}

fn print_config(path: &Path, config: &config::Config) {
    println!("{} is valid\n", path.display());
    println!("MFA device:      {}", config.mfa.serial);
    println!("Long-term keys:  [{}]", config.mfa.source_profile);
    println!(
        "MFA session:     [{}], {}",
        config.mfa.session_profile,
        format_remaining(i64::from(config.mfa.duration_secs))
    );
    match &config.region {
        Some(region) => println!("STS region:      {region}"),
        None => println!(
            "STS region:      from profile [{}] in ~/.aws/config, else us-east-1",
            config.mfa.source_profile
        ),
    }
    println!("Session name:    {}\n", config.session_name);

    let width = config
        .profiles
        .iter()
        .map(|p| p.name.len())
        .max()
        .unwrap_or(0);
    for profile in &config.profiles {
        println!(
            "{:width$}  {}  ({})",
            profile.name,
            profile.role_arn,
            format_remaining(i64::from(profile.duration_secs))
        );
    }
}

fn run_init(config_path: &Path, force: bool) -> Result<()> {
    ensure!(
        force || !config_path.exists(),
        "{} already exists: use --force to overwrite it",
        config_path.display()
    );
    ensure!(
        std::io::stdin().is_terminal(),
        "init is interactive and needs a terminal"
    );
    let text = init::run_wizard(&mut std::io::stdin().lock(), &mut std::io::stderr())?;
    credentials_file::write_atomic(config_path, &text)?;
    println!("Wrote {}", config_path.display());
    println!("Next: run `aws-auth` to log in.");
    Ok(())
}
