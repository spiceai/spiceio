#!/bin/bash
# Check the exact job-wide exports without starting a proxy or an sccache server.
set -euo pipefail

root=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
endpoint=http://127.0.0.1:8341
base="SCCACHE_ENDPOINT=$endpoint"

check_exports() {
  local expected=$1
  shift
  printf 'PRIOR_STEP=keep\n' > "$tmp/job-env"
  env -i PATH="$PATH" GITHUB_ENV="$tmp/job-env" "$@" \
    /bin/bash "$root/export-client-env.sh" "$endpoint"
  diff -u <(printf 'PRIOR_STEP=keep\n%s\n' "$expected") "$tmp/job-env"
}

# Mutable jobs and jobs opting out keep the original behavior.
check_exports "$base" SPICEIO_IMMUTABLE_OBJECTS=0
check_exports "$base" SPICEIO_IMMUTABLE_OBJECTS=1 INPUT_SCCACHE_DEFAULTS=false
check_exports "$base
AWS_ENDPOINT_URL=$endpoint" SPICEIO_IMMUTABLE_OBJECTS=0 EXPORT_AWS_ENDPOINT=Yes

# sccache can be installed later in the job. No version probe is needed.
check_exports "$base
SCCACHE_BASEDIRS_GIT_ROOT=1
SCCACHE_ALLOW_INCREMENTAL=cache" SPICEIO_IMMUTABLE_OBJECTS=1
check_exports "$base
SCCACHE_ALLOW_INCREMENTAL=cache" SPICEIO_IMMUTABLE_OBJECTS=1 SCCACHE_BASEDIRS=/custom
check_exports "$base
SCCACHE_BASEDIRS_GIT_ROOT=1" SPICEIO_IMMUTABLE_OBJECTS=1 SCCACHE_ALLOW_INCREMENTAL=1
check_exports "$base" SPICEIO_IMMUTABLE_OBJECTS=1 SCCACHE_BASEDIRS_GIT_ROOT=0 SCCACHE_ALLOW_INCREMENTAL=
echo "setup action client environment ok"
