#!/usr/bin/env bash
# Opens the door like a hurried engineer would: port 22 (or --port) of the demo security group to
# 0.0.0.0/0, with your own identity, then times how long it stays open (checks every 3 seconds).
# For the rehearsal (measure both robots) and as a fallback for the console step of the demo.
# The effect we're after: a robot closes it. Fast robot on: seconds. Off: AWS Config, minutes.
#
#   bash scripts/open-door.sh                          # port 22, watch for 15 minutes at most
#   bash scripts/open-door.sh --port 3389              # RDP (only the fast robot watches 3389)
#   bash scripts/open-door.sh --watch-minutes 0        # open and leave (prepare act 3 before class)
#   bash scripts/open-door.sh --region eu-west-3 --profile training
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"
PORT='22'
WATCH_MINUTES='15'
POLL=${DOOR_POLL_SECONDS:-3}
while [ $# -gt 0 ]; do
  if common_option "$@"; then shift 2; continue; fi
  case "$1" in
    --port) need "$@"; PORT=$2; shift 2 ;;
    --watch-minutes) need "$@"; WATCH_MINUTES=$2; shift 2 ;;
    -h | --help) sed -n '2,10s/^# \{0,1\}//p' scripts/open-door.sh; exit 0 ;;
    *) die "Unknown option: $1" ;;
  esac
done
grep -Eq '^[0-9]{1,5}$' <<<"$PORT" && [ "$PORT" -le 65535 ] || die "Not a port: $PORT"
grep -Eq '^[0-9]{1,3}$' <<<"$WATCH_MINUTES" || die "Not a number of minutes: $WATCH_MINUTES"
start
read_outputs
SG=$(output SecurityGroupId)
FAST=$(output FastRobotRuleName)
STATE=$(awst events describe-rule --name "$FAST" --query State) || STATE='unknown'

RULE_ID=$(awst ec2 authorize-security-group-ingress --group-id "$SG" --protocol tcp --port "$PORT" \
  --cidr 0.0.0.0/0 --query 'SecurityGroupRules[0].SecurityGroupRuleId') \
  || die "Opening the door failed. Already open? Run scripts/status.sh."
OPENED=$(date +%s)
echo "$(date -u +%H:%M:%S) UTC  Door OPEN: $RULE_ID, tcp $PORT from 0.0.0.0/0 on $SG (fast robot: $STATE)"
if [ "$WATCH_MINUTES" = '0' ]; then
  echo 'Not watching. A robot will close it: check with scripts/status.sh.'
  exit 0
fi

LIMIT=$((WATCH_MINUTES * 60))
NEXT_NEWS=30
while :; do
  sleep "$POLL"
  ELAPSED=$(($(date +%s) - OPENED))
  LEFT=$(awst ec2 describe-security-group-rules --filters "Name=group-id,Values=$SG" \
    --query "length(SecurityGroupRules[?SecurityGroupRuleId=='$RULE_ID'])") || LEFT='?'
  if [ "$LEFT" = '0' ]; then
    echo "$(date -u +%H:%M:%S) UTC  Door CLOSED after $ELAPSED s (measured from this shell, every $POLL s)."
    if [ "$STATE" = 'ENABLED' ]; then
      echo 'Fast robot was ON: see its log group or the e-mail "[fast robot] Door closed..." for its own count.'
    else
      echo 'Fast robot was OFF: the compliance robot closed it. AWS Config > Rules > the rule > Remediation status.'
    fi
    exit 0
  fi
  if [ "$ELAPSED" -ge "$LIMIT" ]; then
    echo "$(date -u +%H:%M:%S) UTC  Still OPEN after $WATCH_MINUTES min. Check with scripts/status.sh, or close it yourself:"
    echo "  aws ec2 revoke-security-group-ingress --group-id $SG --security-group-rule-ids $RULE_ID --region $REGION"
    exit 1
  fi
  if [ "$ELAPSED" -ge "$NEXT_NEWS" ]; then
    echo "$(date -u +%H:%M:%S) UTC  still open after $ELAPSED s..."
    NEXT_NEWS=$((NEXT_NEWS + 30))
  fi
done
