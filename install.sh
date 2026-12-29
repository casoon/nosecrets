#!/bin/sh
# Kept so older links keep working. Runs the installer that each release ships:
#
#   curl --proto '=https' --tlsv1.2 -LsSf https://github.com/casoon/nosecrets/releases/latest/download/nosecrets-cli-installer.sh | sh
#
# NOSECRETS_VERSION (or VERSION) pins a release newer than 0.6.0, the last one without this
# installer (default: latest).
# NOSECRETS_INSTALL_DIR installs into another directory without touching PATH.
# Without it, a nosecrets already on PATH in a writable directory is replaced in place.
set -eu
version="${NOSECRETS_VERSION:-${VERSION:-latest}}"
if [ "$version" = "latest" ]; then
  url="https://github.com/casoon/nosecrets/releases/latest/download/nosecrets-cli-installer.sh"
else
  url="https://github.com/casoon/nosecrets/releases/download/v${version#v}/nosecrets-cli-installer.sh"
fi
dir="${NOSECRETS_INSTALL_DIR:-}"
if [ -z "$dir" ] && existing="$(command -v nosecrets 2>/dev/null)"; then
  if [ -w "$(dirname "$existing")" ]; then
    dir="$(dirname "$existing")"
  else
    echo "Note: $existing is not writable; installing to ~/.local/bin instead. Remove the old binary or put ~/.local/bin first on PATH." >&2
  fi
fi
if [ -n "$dir" ]; then
  NOSECRETS_CLI_UNMANAGED_INSTALL="$dir"
  export NOSECRETS_CLI_UNMANAGED_INSTALL
fi
# Download first: in "curl | sh" a failed download would go unnoticed and end with status 0.
if ! installer="$(curl --proto '=https' --tlsv1.2 -LsSf "$url")"; then
  echo "Error: could not download $url; nothing was installed." >&2
  exit 1
fi
printf '%s\n' "$installer" | sh
