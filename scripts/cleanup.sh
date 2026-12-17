#!/usr/bin/env bash
# Deletes the self-closing door. If the stack created the AWS Config recorder, it stops it first
# (a delivery channel cannot be deleted while its recorder runs). Then it deletes the stack, and
# empties and deletes the evidence bucket that the stack keeps on purpose (Retain).
# An AWS Config recorder or a CloudTrail trail that existed before the demo is never touched.
#
#   bash scripts/cleanup.sh
#   bash scripts/cleanup.sh --region eu-west-3 --profile training
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"
while [ $# -gt 0 ]; do
  if common_option "$@"; then shift 2; continue; fi
  case "$1" in
    -h | --help) sed -n '2,8s/^# \{0,1\}//p' scripts/cleanup.sh; exit 0 ;;
    *) die "Unknown option: $1" ;;
  esac
done
start
read_outputs
OWN_RECORDER=$(output_or_empty RecorderCreatedByStack)
BUCKET=$(output_or_empty EvidenceBucketName)

if [ "$OWN_RECORDER" = 'true' ]; then
  printf '\n== Stopping the AWS Config recorder that the stack created\n'
  awst configservice stop-configuration-recorder --configuration-recorder-name default >/dev/null \
    || warn 'Stopping the recorder failed: the stack deletion may stop on the delivery channel.'
fi

printf '\n== Deleting %s in %s (about 3 minutes)\n' "$STACK" "$REGION"
aws cloudformation delete-stack --stack-name "$STACK" "${AWS_ARGS[@]}" || die "Deleting $STACK failed."
aws cloudformation wait stack-delete-complete --stack-name "$STACK" "${AWS_ARGS[@]}" \
  || die "The deletion of $STACK did not finish: see the Events tab of the stack in the CloudFormation console."

if [ -n "$BUCKET" ]; then
  printf '\n== Emptying and deleting the evidence bucket %s\n' "$BUCKET"
  aws s3 rm "s3://$BUCKET" --recursive --only-show-errors "${AWS_ARGS[@]}" || die "Emptying $BUCKET failed."
  aws s3 rb "s3://$BUCKET" "${AWS_ARGS[@]}" || die "Deleting $BUCKET failed: run this script's two s3 commands again in a minute."
fi

echo
echo 'Deleted: security group, VPC, both robots, Config rule and remediation, topic, roles, log group.'
if [ "$OWN_RECORDER" = 'true' ]; then
  echo 'The AWS Config recorder, its delivery channel and the bucket that the stack created are gone too.'
else
  echo 'Your AWS Config recorder was not touched: it keeps the history of the deleted security group.'
fi
echo 'CloudTrail Event history keeps the API calls of the demo for 90 days (free, read-only).'
