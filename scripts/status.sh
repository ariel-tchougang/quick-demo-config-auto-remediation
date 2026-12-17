#!/usr/bin/env bash
# Both robots at a glance: is the door open, is the fast robot on, what does AWS Config say,
# and the last automatic remediations. Reads only, changes nothing.
#
#   bash scripts/status.sh
#   bash scripts/status.sh --region eu-west-3 --profile training
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"
while [ $# -gt 0 ]; do
  if common_option "$@"; then shift 2; continue; fi
  case "$1" in
    -h | --help) sed -n '2,6s/^# \{0,1\}//p' scripts/status.sh; exit 0 ;;
    *) die "Unknown option: $1" ;;
  esac
done
start
read_outputs
SG=$(output SecurityGroupId)
FAST=$(output FastRobotRuleName)
RULE=$(output ConfigRuleName)

printf '\n== The self-closing door (%s, %s)\n' "$SG" "$REGION"
OPEN=$(awst ec2 describe-security-group-rules --filters "Name=group-id,Values=$SG" \
  --query "SecurityGroupRules[?!IsEgress && (CidrIpv4=='0.0.0.0/0' || CidrIpv6=='::/0')].[SecurityGroupRuleId, IpProtocol, FromPort, ToPort, CidrIpv4 || CidrIpv6]") \
  || die 'Reading the security group rules failed.'
if [ -z "$OPEN" ]; then
  echo 'Door:                 closed (no inbound rule from 0.0.0.0/0 or ::/0)'
else
  echo 'Door:                 OPEN to the world:'
  sed 's/^/                      /' <<<"$OPEN"
fi
echo "Fast robot:           $(awst events describe-rule --name "$FAST" --query State || echo unknown) ($FAST)"
echo "Config verdict:       $(awst configservice describe-compliance-by-config-rule --config-rule-names "$RULE" \
  --query 'ComplianceByConfigRules[0].Compliance.ComplianceType' || echo unknown) ($RULE; None = not evaluated yet)"
echo "Last evaluation:      $(awst configservice describe-config-rule-evaluation-status --config-rule-names "$RULE" \
  --query 'ConfigRulesEvaluationStatus[0].[LastSuccessfulEvaluationTime, LastErrorMessage]' || echo unknown)"
echo 'Remediations:         (state, invoked, last update)'
REMEDIATIONS=$(awst configservice describe-remediation-execution-status --config-rule-name "$RULE" \
  --query 'RemediationExecutionStatuses[].[State, InvocationTime, LastUpdatedTime]' || echo unknown)
sed 's/^/                      /' <<<"${REMEDIATIONS:-none yet}"
echo "Recorder:             $(awst configservice describe-configuration-recorder-status \
  --query 'ConfigurationRecordersStatus[0].[name, recording, lastStatus]' || echo unknown) (name, recording, last status)"
