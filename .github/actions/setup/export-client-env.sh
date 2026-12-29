#!/bin/bash
# Export the actual endpoint after port selection and the readiness checks.
set -euo pipefail
endpoint=${1:?missing endpoint}
echo "SCCACHE_ENDPOINT=$endpoint" >> "$GITHUB_ENV"

# AWS_ENDPOINT_URL redirects every SDK in the job, including unrelated tests.
# Keep it opt-in (issue #38).
case "$(printf '%s' "${EXPORT_AWS_ENDPOINT:-}" | tr '[:upper:]' '[:lower:]')" in
  1|true|yes) echo "AWS_ENDPOINT_URL=$endpoint" >> "$GITHUB_ENV" ;;
esac

# The job can install sccache after spiceio. Set compile-time defaults here
# without inspecting the runner's preinstalled binary or changing Cargo flags.
[[ "$SPICEIO_IMMUTABLE_OBJECTS" == 1 ]] || exit 0
case "$(printf '%s' "${INPUT_SCCACHE_DEFAULTS-true}" | tr '[:upper:]' '[:lower:]')" in
  1|true|yes) ;;
  *) exit 0 ;;
esac

# Respect explicit settings, including an empty value. A caller that supplied
# a base directory list already chose which paths may share cache entries.
if [[ -z "${SCCACHE_BASEDIRS+x}" && -z "${SCCACHE_BASEDIRS_GIT_ROOT+x}" ]]; then
  echo "SCCACHE_BASEDIRS_GIT_ROOT=1" >> "$GITHUB_ENV"
fi
if [[ -z "${SCCACHE_ALLOW_INCREMENTAL+x}" ]]; then
  echo "SCCACHE_ALLOW_INCREMENTAL=cache" >> "$GITHUB_ENV"
fi
