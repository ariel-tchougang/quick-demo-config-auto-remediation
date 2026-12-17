# Shared by the other scripts (sourced, not run). Reads nothing and changes nothing by itself.
# Works with bash on Linux, AWS CloudShell and Git Bash (Windows).
# shellcheck shell=bash
set -euo pipefail
export AWS_PAGER=''
# Git Bash only: never rewrite arguments that look like a path (log group names)
export MSYS_NO_PATHCONV=1

STACK='self-closing-door'
DEMO_TAG='Application=quick-demo-config-auto-remediation'
REGION='eu-west-1'
PROFILE_NAME=''

# All paths are relative to the demo folder
cd "$(dirname "${BASH_SOURCE[0]}")/.."

die() { echo "ERROR: $*" >&2; exit 1; }
warn() { echo "WARNING: $*" >&2; }
need() { [ $# -ge 2 ] || die "$1 needs a value. See --help."; }

# Reads the options every script shares. Usage: if common_option "$@"; then shift 2; fi
common_option() {
  case "$1" in
    --region) need "$@"; REGION=$2 ;;
    --profile) need "$@"; PROFILE_NAME=$2 ;;
    --stack-name) need "$@"; STACK=$2 ;;
    *) return 1 ;;
  esac
}

# Call once, after the options are read
start() {
  grep -Eq '^[a-z]{2}(-gov)?-[a-z]+-[0-9]$' <<<"$REGION" || die "Not a Region name: $REGION"
  grep -Eq '^[A-Za-z][A-Za-z0-9-]{0,30}$' <<<"$STACK" || die "Not a stack name (letters, digits, -; 31 at most): $STACK"
  AWS_ARGS=(--region "$REGION")
  if [ -n "$PROFILE_NAME" ]; then AWS_ARGS+=(--profile "$PROFILE_NAME"); fi
  command -v aws >/dev/null 2>&1 || die 'The AWS CLI v2 is needed.'
}

# aws with the Region and the profile, text output, no carriage return (Git Bash on Windows)
awst() {
  local out
  out=$(aws "$@" --output text "${AWS_ARGS[@]}") || return $?
  printf '%s' "$out" | tr -d '\r'
}

# Reads the outputs of the stack once, then "output Name" gives one value
read_outputs() {
  OUTPUTS=$(awst cloudformation describe-stacks --stack-name "$STACK" \
    --query 'Stacks[0].Outputs[].[OutputKey,OutputValue]') || die "Reading the stack $STACK failed. Is it deployed in $REGION?"
}
output() {
  local value
  value=$(awk -F'\t' -v key="$1" '$1 == key { print $2 }' <<<"$OUTPUTS")
  [ -n "$value" ] || die "The stack has no output named $1."
  printf '%s' "$value"
}
# Same, but empty when the output does not exist (conditional outputs)
output_or_empty() {
  awk -F'\t' -v key="$1" '$1 == key { print $2 }' <<<"$OUTPUTS"
}

console() { printf 'https://%s.console.aws.amazon.com/%s' "$REGION" "$1"; }
