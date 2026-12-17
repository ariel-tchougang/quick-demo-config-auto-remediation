<#
Switches the fast robot on or off: enables or disables its EventBridge rule. Off, nothing reacts
to the CloudTrail event any more and only the compliance robot (AWS Config) is left (act 2).
The console does the same: Amazon EventBridge > Rules > self-closing-door-fast-robot > Enable / Disable.

  .\scripts\robot.ps1 off
  .\scripts\robot.ps1 on -Region eu-west-3 -AwsProfile training
  .\scripts\robot.ps1 status
#>
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateSet('on', 'off', 'status')]
    [string]$Action,
    [ValidatePattern('^[a-z]{2}(-gov)?-[a-z]+-[0-9]$')]
    [string]$Region = 'eu-west-1',
    [string]$AwsProfile = '',
    [ValidatePattern('^[A-Za-z][A-Za-z0-9-]{0,30}$')]
    [string]$StackName = 'self-closing-door'
)
. (Join-Path $PSScriptRoot 'common.ps1')
$o = Get-StackOutput
$fast = $o.FastRobotRuleName

if ($Action -eq 'on') { $null = Get-AwsText @('events', 'enable-rule', '--name', $fast) "Enabling $fast" }
if ($Action -eq 'off') { $null = Get-AwsText @('events', 'disable-rule', '--name', $fast) "Disabling $fast" }
$state = Get-AwsText @('events', 'describe-rule', '--name', $fast, '--query', 'State') "Reading $fast"
switch ($state) {
    'ENABLED' { Write-Host "Fast robot ON: $fast is ENABLED (the door closes within seconds)." }
    'DISABLED' { Write-Host "Fast robot OFF: $fast is DISABLED (only the compliance robot is left: AWS Config, minutes)." }
    default { Write-Host "Fast robot: $fast is $state." }
}
