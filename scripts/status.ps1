<#
Both robots at a glance: is the door open, is the fast robot on, what does AWS Config say,
and the last automatic remediations. Reads only, changes nothing.

  .\scripts\status.ps1
  .\scripts\status.ps1 -Region eu-west-3 -AwsProfile training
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
$sg = $o.SecurityGroupId
$rule = $o.ConfigRuleName
$pad = ' ' * 22
function Get-Or([string[]]$Arguments) {
    $r = Invoke-AwsText $Arguments
    if ($r.Ok) { return $r.Text } else { return 'unknown' }
}

Write-Host "`n== The self-closing door ($sg, $Region)" -ForegroundColor Cyan
$open = Get-AwsText @('ec2', 'describe-security-group-rules', '--filters', "Name=group-id,Values=$sg", '--query',
    "SecurityGroupRules[?!IsEgress && (CidrIpv4=='0.0.0.0/0' || CidrIpv6=='::/0')].[SecurityGroupRuleId, IpProtocol, FromPort, ToPort, CidrIpv4 || CidrIpv6]") `
    'Reading the security group rules'
if (-not $open) {
    Write-Host 'Door:                 closed (no inbound rule from 0.0.0.0/0 or ::/0)'
} else {
    Write-Host 'Door:                 OPEN to the world:' -ForegroundColor Yellow
    foreach ($line in ($open -split "`r?`n")) { Write-Host "$pad$line" }
}
Write-Host "Fast robot:           $(Get-Or @('events', 'describe-rule', '--name', $o.FastRobotRuleName, '--query', 'State')) ($($o.FastRobotRuleName))"
Write-Host "Config verdict:       $(Get-Or @('configservice', 'describe-compliance-by-config-rule', '--config-rule-names', $rule, '--query', 'ComplianceByConfigRules[0].Compliance.ComplianceType')) ($rule; None = not evaluated yet)"
Write-Host "Last evaluation:      $(Get-Or @('configservice', 'describe-config-rule-evaluation-status', '--config-rule-names', $rule, '--query', 'ConfigRulesEvaluationStatus[0].[LastSuccessfulEvaluationTime, LastErrorMessage]'))"
Write-Host 'Remediations:         (state, invoked, last update)'
$remediations = Get-Or @('configservice', 'describe-remediation-execution-status', '--config-rule-name', $rule, '--query', 'RemediationExecutionStatuses[].[State, InvocationTime, LastUpdatedTime]')
if (-not $remediations) { $remediations = 'none yet' }
foreach ($line in ($remediations -split "`r?`n")) { Write-Host "$pad$line" }
Write-Host "Recorder:             $(Get-Or @('configservice', 'describe-configuration-recorder-status', '--query', 'ConfigurationRecordersStatus[0].[name, recording, lastStatus]')) (name, recording, last status)"
