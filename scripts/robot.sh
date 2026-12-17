#!/usr/bin/env bash
# Switches the fast robot on or off: enables or disables its EventBridge rule. Off, nothing reacts
# to the CloudTrail event any more and only the compliance robot (AWS Config) is left (act 2).
# The console does the same: Amazon EventBridge > Rules > self-closing-door-fast-robot > Enable / Disable.
#
#   bash scripts/robot.sh off
#   bash scripts/robot.sh on --region eu-west-3 --profile training
#   bash scripts/robot.sh status
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"
ACTION=''
while [ $# -gt 0 ]; do
  if common_option "$@"; then shift 2; continue; fi
  case "$1" in
    on | off | status) ACTION=$1; shift ;;
    -h | --help) sed -n '2,8s/^# \{0,1\}//p' scripts/robot.sh; exit 0 ;;
    *) die "Unknown option: $1" ;;
  esac
done
[ -n "$ACTION" ] || die 'Say on, off or status. See --help.'
start
read_outputs
FAST=$(output FastRobotRuleName)

case "$ACTION" in
  on) awst events enable-rule --name "$FAST" >/dev/null || die "Enabling $FAST failed." ;;
  off) awst events disable-rule --name "$FAST" >/dev/null || die "Disabling $FAST failed." ;;
esac
STATE=$(awst events describe-rule --name "$FAST" --query State) || die "Reading $FAST failed."
case "$STATE" in
  ENABLED) echo "Fast robot ON: $FAST is ENABLED (the door closes within seconds)." ;;
  DISABLED) echo "Fast robot OFF: $FAST is DISABLED (only the compliance robot is left: AWS Config, minutes)." ;;
  *) echo "Fast robot: $FAST is $STATE." ;;
esac
