# aws-auth

Authenticate to one or several AWS profiles with a single MFA code.

## Requirements

- macOS or Linux, on x86_64 or ARM64.
- Rust 1.94.1 or newer, only to build from source.

The AWS CLI is not needed by `aws-auth` itself.

## Installation

```sh
curl -fsSL https://raw.githubusercontent.com/Screetch/aws-auth/main/install.sh | sh
```

This downloads the latest release for your system into `~/.local/bin`.

To build from source instead, with Rust 1.94.1 or newer:

```sh
cargo install --path .
```

## Getting started

Create the configuration, log in, then use a profile:

```sh
aws-auth init
aws-auth
aws s3 ls --profile staging
```

`aws-auth init` asks for your MFA device ARN, found in the AWS console under
**Security credentials**.

## Configuration

The configuration lives in `~/.config/aws-auth/config.toml`. It contains no
secret, only the description of your setup:

```toml
[mfa]
serial = "arn:aws:iam::111111111111:mfa/my-device"
source_profile = "default"
session_profile = "mfa"

[defaults]
role_name = "OrganizationAccountAccessRole"

[profiles.production]
account_id = "222222222222"

[profiles.staging]
account_id = "333333333333"
role_name = "ReadOnly"
```

To add an account, add a `[profiles.<name>]` block and run `aws-auth`.

| Setting | Meaning | Default |
|---|---|---|
| `mfa.serial` | MFA device ARN | required |
| `mfa.source_profile` | Profile with your IAM keys | `default` |
| `mfa.session_profile` | Profile for the MFA session | required |
| `mfa.duration` | MFA session lifetime, 15m to 36h | `12h` |
| `defaults.role_name` | Role assumed in each account | none |
| `defaults.duration` | Profile lifetime, 15m to 1h | `1h` |
| `defaults.session_name` | Name shown in AWS logs | `aws-auth` |
| `defaults.region` | Region used to log in | region of the source profile |
| `profiles.<name>.account_id` | Account ID, 12 digits | required, unless `role_arn` |
| `profiles.<name>.role_arn` | Full role ARN | |
| `profiles.<name>.role_name` | Role for this profile | |
| `profiles.<name>.duration` | Lifetime for this profile | |

Unknown settings and malformed values are rejected. `aws-auth config check`
validates the file and prints the role resolved for each profile.

Account credentials cannot exceed one hour: AWS caps credentials obtained from
an MFA session, whatever the maximum duration of the role.

## Commands

| Command | Effect |
|---|---|
| `aws-auth` | Refresh every profile, asking for an MFA code only when needed |
| `aws-auth login <profile>...` | Refresh only the given profiles |
| `aws-auth status` | Show the time left for each profile, without calling AWS |
| `aws-auth console <profile>` | Open the AWS web console signed in as this profile |
| `aws-auth init` | Create the configuration interactively |
| `aws-auth config check` | Validate the configuration |
| `aws-auth config path` | Print the path of the configuration file |
| `aws-auth completions <shell>` | Print a completion script for bash, zsh or fish |

| Option | Effect |
|---|---|
| `-m`, `--mfa-token <code>` | Give the MFA code instead of being prompted |
| `--force-mfa` | Open a new MFA session even if the current one is valid |
| `--config <path>` | Use another configuration file |
| `-v`, `--verbose` | Print the files and region in use |

The exit code is `1` when at least one profile could not be refreshed. The
profiles that succeeded are still written.

## Files

| Path | Content | Written by `aws-auth` |
|---|---|---|
| `~/.aws/credentials` | Keys of each profile | At each login |
| `~/.aws/config` | Region of each profile | Never |
| `~/.config/aws-auth/config.toml` | Your configuration | By `init` only |
| `~/.config/aws-auth/state.toml` | Expiration of each profile | At each login |

In `~/.aws/credentials`, only the access key, secret key and session token of
the configured profiles are replaced. The profile holding your IAM keys, other
profiles and comments are left untouched, and the file is replaced atomically.

## Troubleshooting

**A command fails with `ExpiredToken`.** The account credentials are more than
an hour old. Run `aws-auth` and retry.

**"AWS rejected the MFA code".** The code was mistyped, expired or already
used. Wait for the next one.

**"You must specify a region".** `aws-auth` does not set regions. Run
`aws configure set region <region> --profile <name>` once, or pass `--region`.

**The console says "You must first log out".** The browser already has a
session on another account. Click the logout link and run the command again.

## Development

```sh
cargo test
cargo clippy --all-targets -- -D warnings
```
