#!/bin/sh
# Installs the latest aws-auth release into ~/.local/bin.
set -eu

repo="Screetch/aws-auth"
dir="$HOME/.local/bin"

case "$(uname -s)" in
    Darwin) os="apple-darwin" ;;
    Linux) os="unknown-linux-gnu" ;;
    *) echo "aws-auth: unsupported system $(uname -s)" >&2; exit 1 ;;
esac
case "$(uname -m)" in
    arm64 | aarch64) arch="aarch64" ;;
    x86_64 | amd64) arch="x86_64" ;;
    *) echo "aws-auth: unsupported processor $(uname -m)" >&2; exit 1 ;;
esac

url="https://github.com/$repo/releases/latest/download/aws-auth-$arch-$os.tar.gz"
archive="$(mktemp)"
trap 'rm -f "$archive"' EXIT

curl -fsSL "$url" -o "$archive"
mkdir -p "$dir"
tar -xzf "$archive" -C "$dir"

echo "Installed $("$dir/aws-auth" --version) in $dir"
case ":$PATH:" in
    *":$dir:"*) ;;
    *) echo "Add $dir to your PATH to run it as 'aws-auth'." ;;
esac
