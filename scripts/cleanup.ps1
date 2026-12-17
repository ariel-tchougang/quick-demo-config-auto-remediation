<#
Deletes the self-closing door. If the stack created the AWS Config recorder, it stops it first
(a delivery channel cannot be deleted while its recorder runs). Then it deletes the stack, and
empties and deletes the evidence bucket that the stack keeps on purpose (Retain).
An AWS Config recorder or a CloudTrail trail that existed before the demo is never touched.

  .\scripts\cleanup.ps1
  .\scripts\cleanup.ps1 -Region eu-west-3 -AwsProfile training
#>
param(
    [ValidatePattern('^[a-z]{2}(-gov)?-[a-z]+-[0-9]$')]
    [string]$Region = 'eu-west-1',
    [string]$AwsProfile = '',
    [ValidatePattern('^[A-Za-z][A-Za-z0-9-]{0,30}$')]
    [string]$StackName = 'self-closing-door'
)
. (Join-Path $PSScriptRoot 'common.ps1')
$o = Get-StackOutput
$ownRecorder = $o.RecorderCreatedByStack
$bucket = $o.EvidenceBucketName

if ($ownRecorder -eq 'true') {
    Write-Host "`n== Stopping the AWS Config recorder that the stack created" -ForegroundColor Cyan
    $r = Invoke-AwsText @('configservice', 'stop-configuration-recorder', '--configuration-recorder-name', 'default')
    if (-not $r.Ok) { Write-Warning "Stopping the recorder failed: the stack deletion may stop on the delivery channel. $($r.Error)" }
}

Write-Host "`n== Deleting $StackName in $Region (about 3 minutes)" -ForegroundColor Cyan
aws cloudformation delete-stack --stack-name $StackName @(Get-AwsArgs)
Assert-Ok "Deleting $StackName"
aws cloudformation wait stack-delete-complete --stack-name $StackName @(Get-AwsArgs)
Assert-Ok "Waiting for the deletion of $StackName (see the Events tab of the stack)"

if ($bucket) {
    Write-Host "`n== Emptying and deleting the evidence bucket $bucket" -ForegroundColor Cyan
    aws s3 rm "s3://$bucket" --recursive --only-show-errors @(Get-AwsArgs)
    Assert-Ok "Emptying $bucket"
    aws s3 rb "s3://$bucket" @(Get-AwsArgs)
    Assert-Ok "Deleting $bucket (run this script's two s3 commands again in a minute)"
}

Write-Host ''
Write-Host 'Deleted: security group, VPC, both robots, Config rule and remediation, topic, roles, log group.'
if ($ownRecorder -eq 'true') {
    Write-Host 'The AWS Config recorder, its delivery channel and the bucket that the stack created are gone too.'
} else {
    Write-Host 'Your AWS Config recorder was not touched: it keeps the history of the deleted security group.'
}
Write-Host 'CloudTrail Event history keeps the API calls of the demo for 90 days (free, read-only).'
