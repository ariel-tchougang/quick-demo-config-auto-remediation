#!/usr/bin/env bash
# Builds the self-closing door (stack self-closing-door): a security group, the fast robot
# (EventBridge + Lambda), the compliance robot (AWS Config rule restricted-ssh + SSM remediation).
# It first checks the account: an AWS Config recorder (one per account and Region) and a CloudTrail
# trail (EventBridge needs one). It creates them only when they are missing, and says so.
#
#   bash scripts/deploy.sh                                  # eu-west-1, default profile
#   bash scripts/deploy.sh --region eu-west-3 --profile training
#   bash scripts/deploy.sh --email trainer@example.com      # the robots' messages by e-mail
#   bash scripts/deploy.sh --recorder reuse --trail create  # override the checks (auto by default)
#   bash scripts/deploy.sh --fast-robot off                 # start with the fast robot switched off
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"
RECORDER_MODE='auto'
TRAIL_MODE='auto'
EMAIL=''
FAST_ROBOT=''
while [ $# -gt 0 ]; do
  if common_option "$@"; then shift 2; continue; fi
  case "$1" in
    --recorder) need "$@"; RECORDER_MODE=$2; shift 2 ;;
    --trail) need "$@"; TRAIL_MODE=$2; shift 2 ;;
    --email) need "$@"; EMAIL=$2; shift 2 ;;
    --fast-robot) need "$@"; FAST_ROBOT=$2; shift 2 ;;
    -h | --help) sed -n '2,13s/^# \{0,1\}//p' scripts/deploy.sh; exit 0 ;;
    *) die "Unknown option: $1" ;;
  esac
done
case "$RECORDER_MODE" in auto | create | reuse) ;; *) die 'Use --recorder auto, create or reuse.' ;; esac
case "$TRAIL_MODE" in auto | create | reuse) ;; *) die 'Use --trail auto, create or reuse.' ;; esac
case "$FAST_ROBOT" in '' | on | off) ;; *) die 'Use --fast-robot on or off.' ;; esac
if [ -n "$EMAIL" ] && ! grep -Eq '^[^@[:space:]]+@[^@[:space:]]+\.[^@[:space:]]+$' <<<"$EMAIL"; then
  die "Not an e-mail address: $EMAIL"
fi
start

printf '\n== Checking the account in %s\n' "$REGION"

# A redeploy must keep what this stack created (otherwise "auto" would see its own recorder)
OWN_RECORDER='false'
OWN_TRAIL='false'
if OUTPUTS=$(awst cloudformation describe-stacks --stack-name "$STACK" \
  --query 'Stacks[0].Outputs[].[OutputKey,OutputValue]' 2>/dev/null); then
  OWN_RECORDER=$(output_or_empty RecorderCreatedByStack)
  OWN_TRAIL=$(output_or_empty TrailCreatedByStack)
  echo "The stack $STACK exists: update."
fi

# --- AWS Config: one customer managed configuration recorder per account and per Region ---------
# Without a name, describe-configuration-recorders returns the customer managed recorder only
# (service-linked recorders of Security Hub, CloudWatch... are not listed and do not count).
RECORDER_QUERY="ConfigurationRecorders[0].[name, recordingGroup.allSupported, recordingGroup.recordingStrategy.useOnly, \
contains(recordingGroup.resourceTypes || \`[]\`, 'AWS::EC2::SecurityGroup'), \
contains(recordingGroup.exclusionByResourceTypes.resourceTypes || \`[]\`, 'AWS::EC2::SecurityGroup'), \
contains(recordingGroup.resourceTypes || \`[]\`, 'AWS::Config::ResourceCompliance'), \
contains(recordingGroup.exclusionByResourceTypes.resourceTypes || \`[]\`, 'AWS::Config::ResourceCompliance'), \
recordingMode.recordingFrequency, \
recordingMode.recordingModeOverrides[?contains(resourceTypes || \`[]\`, 'AWS::EC2::SecurityGroup')].recordingFrequency | [0]]"
if [ "$OWN_RECORDER" = 'true' ]; then
  CREATE_RECORDER='true'
  echo "AWS Config recorder: the one this stack created (kept)."
else
  RECORDER=$(awst configservice describe-configuration-recorders --query "$RECORDER_QUERY") \
    || die 'Reading the AWS Config recorders failed (permission config:DescribeConfigurationRecorders?).'
  IFS=$'\t' read -r R_NAME R_ALL R_STRATEGY R_SG_IN R_SG_OUT R_RC_IN R_RC_OUT R_FREQ R_SG_FREQ <<<"$RECORDER"
  if [ -z "${R_NAME:-}" ] || [ "$R_NAME" = 'None' ]; then
    [ "$RECORDER_MODE" != 'reuse' ] || die "--recorder reuse: there is no AWS Config recorder in $REGION."
    CHANNEL=$(awst configservice describe-delivery-channels --query 'DeliveryChannels[0].name') \
      || die 'Reading the AWS Config delivery channels failed.'
    [ "$CHANNEL" = 'None' ] || [ -z "$CHANNEL" ] \
      || die "A delivery channel ($CHANNEL) exists without a recorder in $REGION. Delete it, or set up AWS Config by hand, then use --recorder reuse."
    CREATE_RECORDER='true'
    echo "AWS Config recorder: none in $REGION -> the stack creates one (security groups and compliance history only)."
  else
    [ "$RECORDER_MODE" != 'create' ] \
      || die "--recorder create: the recorder $R_NAME already exists. Only one per account and Region: use --recorder reuse."
    CREATE_RECORDER='false'
    case "$R_STRATEGY" in
      ALL_SUPPORTED_RESOURCE_TYPES) SG_RECORDED='True'; RC_RECORDED='True' ;;
      EXCLUSION_BY_RESOURCE_TYPES)
        SG_RECORDED='True'; [ "$R_SG_OUT" != 'True' ] || SG_RECORDED='False'
        RC_RECORDED='True'; [ "$R_RC_OUT" != 'True' ] || RC_RECORDED='False' ;;
      *) if [ "$R_ALL" = 'True' ]; then SG_RECORDED='True'; RC_RECORDED='True'
         else SG_RECORDED=$R_SG_IN; RC_RECORDED=$R_RC_IN; fi ;;
    esac
    [ "$SG_RECORDED" = 'True' ] \
      || die "The AWS Config recorder $R_NAME does not record AWS::EC2::SecurityGroup. Add that type to it (AWS Config > Settings), or use another Region. This script never changes your recorder."
    FREQUENCY=$R_SG_FREQ
    if [ -z "$FREQUENCY" ] || [ "$FREQUENCY" = 'None' ]; then FREQUENCY=$R_FREQ; fi
    if [ "$FREQUENCY" = 'DAILY' ]; then
      warn "The recorder $R_NAME records security groups DAILY: AWS Config would see the open door the next day only. Act 2 needs CONTINUOUS recording."
    fi
    if [ "$RC_RECORDED" != 'True' ]; then
      warn "The recorder $R_NAME does not record AWS::Config::ResourceCompliance: the resource timeline will show no compliance events (the rule and the remediation still work)."
    fi
    RECORDING=$(awst configservice describe-configuration-recorder-status --configuration-recorder-names "$R_NAME" \
      --query 'ConfigurationRecordersStatus[0].recording') || RECORDING='unknown'
    [ "$RECORDING" = 'True' ] || warn "The recorder $R_NAME is not recording (status: $RECORDING): start it before class."
    echo "AWS Config recorder: $R_NAME exists and records security groups -> reused, left untouched."
  fi
fi

# --- CloudTrail: EventBridge receives "AWS API Call via CloudTrail" only if a trail logs -----------
if [ "$OWN_TRAIL" = 'true' ]; then
  CREATE_TRAIL='true'
  echo "CloudTrail trail: the one this stack created (kept)."
elif [ "$TRAIL_MODE" = 'create' ]; then
  CREATE_TRAIL='true'
  echo "CloudTrail trail: --trail create -> the stack creates one (management events, $REGION only)."
elif [ "$TRAIL_MODE" = 'reuse' ]; then
  CREATE_TRAIL='false'
  echo "CloudTrail trail: --trail reuse -> not checked."
else
  TRAILS=$(awst cloudtrail describe-trails --query "trailList[?IsMultiRegionTrail || HomeRegion=='$REGION'].TrailARN") \
    || die 'Reading the CloudTrail trails failed (permission cloudtrail:DescribeTrails?).'
  LOGGING=''
  UNKNOWN=''
  for ARN in $TRAILS; do
    [ "$ARN" != 'None' ] || continue
    if STATUS=$(awst cloudtrail get-trail-status --name "$ARN" --query IsLogging 2>/dev/null); then
      if [ "$STATUS" = 'True' ]; then LOGGING=$ARN; break; fi
    else
      UNKNOWN=$ARN # an organization trail seen from a member account, for example
    fi
  done
  if [ -n "$LOGGING" ]; then
    CREATE_TRAIL='false'
    echo "CloudTrail trail: ${LOGGING##*/} logs in $REGION -> reused."
  elif [ -n "$UNKNOWN" ]; then
    CREATE_TRAIL='false'
    warn "CloudTrail trail: ${UNKNOWN##*/} covers $REGION but its status cannot be read (organization trail?). Reused: check in rehearsal that the fast robot reacts, otherwise redeploy with --trail create."
  else
    CREATE_TRAIL='true'
    echo "CloudTrail trail: none logs in $REGION -> the stack creates one (management events, $REGION only)."
  fi
fi

PARAMETERS=("CreateRecorder=$CREATE_RECORDER" "CreateTrail=$CREATE_TRAIL")
if [ -n "$EMAIL" ]; then PARAMETERS+=("NotificationEmail=$EMAIL"); fi
if [ "$FAST_ROBOT" = 'on' ]; then PARAMETERS+=('FastRobotState=ENABLED'); fi
if [ "$FAST_ROBOT" = 'off' ]; then PARAMETERS+=('FastRobotState=DISABLED'); fi

printf '\n== Building the self-closing door: stack %s in %s (about 3 minutes)\n' "$STACK" "$REGION"
aws cloudformation deploy --template-file template.yaml --stack-name "$STACK" \
  --capabilities CAPABILITY_IAM --tags "$DEMO_TAG" --no-fail-on-empty-changeset \
  --parameter-overrides "${PARAMETERS[@]}" "${AWS_ARGS[@]}" \
  || die "Deploying $STACK failed: see the Events tab of the stack in the CloudFormation console."

read_outputs
SG=$(output SecurityGroupId)
RULE=$(output ConfigRuleName)
FAST=$(output FastRobotRuleName)
LOGS=$(output FastRobotLogGroup)
STATE=$(awst events describe-rule --name "$FAST" --query State) || STATE='unknown'
P=''
if [ -n "$PROFILE_NAME" ]; then P=" --profile $PROFILE_NAME"; fi
printf '\n== Ready\n'
echo "The door:            $SG ($(output SecurityGroupName)): SSH from 203.0.113.0/24 only, COMPLIANT"
echo "Fast robot:          EventBridge rule $FAST is $STATE -> Lambda $(output FastRobotFunctionName)"
echo "Compliance robot:    AWS Config rule $RULE -> $(output RemediationDocument) (automatic)"
echo "Recorder / trail:    created by the stack: $CREATE_RECORDER / $CREATE_TRAIL"
if [ -n "$EMAIL" ]; then
  echo "E-mail:              confirm the subscription sent to $EMAIL (AWS Notifications) BEFORE class"
fi
echo
echo "Security group:      $(console "ec2/home?region=$REGION#SecurityGroup:groupId=$SG")"
echo "Fast robot rule:     $(console "events/home?region=$REGION#/eventbus/default/rules/$FAST")"
echo "Fast robot logs:     $(console "cloudwatch/home?region=$REGION#logsV2:log-groups/log-group/${LOGS//\//\$252F}")"
echo "Config rule:         $(console "config/home?region=$REGION#/rules/details?configRuleName=$RULE")"
echo "Config resource:     $(console "config/home?region=$REGION#/resources/details?resourceId=$SG&resourceType=AWS::EC2::SecurityGroup")"
echo
echo "Wait until the Config rule shows the group as Compliant (first evaluation, a few minutes), then rehearse:"
echo "  bash scripts/open-door.sh$P --region $REGION     # opens 22 to the world and times the robot"
echo "  bash scripts/robot.sh off$P --region $REGION     # fast robot off (act 2), 'on' to switch it back"
echo "  bash scripts/status.sh$P --region $REGION        # both robots at a glance"
echo "After class:          bash scripts/cleanup.sh$P --region $REGION"
