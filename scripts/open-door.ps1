<#
Opens the door like a hurried engineer would: port 22 (or -Port) of the demo security group to
0.0.0.0/0, with your own identity, then times how long it stays open (checks every 3 seconds).
For the rehearsal (measure both robots) and as a fallback for the console step of the demo.
The effect we're after: a robot closes it. Fast robot on: seconds. Off: AWS Config, minutes.

  .\scripts\open-door.ps1                           # port 22, watch for 15 minutes at most
  .\scripts\open-door.ps1 -Port 3389                # RDP (only the fast robot watches 3389)
  .\scripts\open-door.ps1 -WatchMinutes 0           # open and leave (prepare act 3 before class)
  .\scripts\open-door.ps1 -Region eu-west-3 -AwsProfile training
#>
param(
    [ValidatePattern('^[a-z]{2}(-gov)?-[a-z]+-[0-9]$')]
    [string]$Region = 'eu-west-1',
    [string]$AwsProfile = '',
    [ValidatePattern('^[A-Za-z][A-Za-z0-9-]{0,30}$')]
    [string]$StackName = 'self-closing-door',
    [ValidateRange(0, 65535)]
    [int]$Port = 22,
    [ValidateRange(0, 999)]
    [int]$WatchMinutes = 15
)
. (Join-Path $PSScriptRoot 'common.ps1')
$poll = if ($env:DOOR_POLL_SECONDS) { [int]$env:DOOR_POLL_SECONDS } else { 3 }
$o = Get-StackOutput
$sg = $o.SecurityGroupId
$s = Invoke-AwsText @('events', 'describe-rule', '--name', $o.FastRobotRuleName, '--query', 'State')
$state = if ($s.Ok) { $s.Text } else { 'unknown' }

$ruleId = Get-AwsText @('ec2', 'authorize-security-group-ingress', '--group-id', $sg, '--protocol', 'tcp',
    '--port', "$Port", '--cidr', '0.0.0.0/0', '--query', 'SecurityGroupRules[0].SecurityGroupRuleId') `
    'Opening the door (already open? run .\scripts\status.ps1)'
$opened = Get-Date
function Get-Clock { return (Get-Date).ToUniversalTime().ToString('HH:mm:ss') }
Write-Host "$(Get-Clock) UTC  Door OPEN: $ruleId, tcp $Port from 0.0.0.0/0 on $sg (fast robot: $state)"
if ($WatchMinutes -eq 0) {
    Write-Host 'Not watching. A robot will close it: check with .\scripts\status.ps1.'
    exit 0
}

$nextNews = 30
while ($true) {
    Start-Sleep -Seconds $poll
    $elapsed = [int]((Get-Date) - $opened).TotalSeconds
    $left = Invoke-AwsText @('ec2', 'describe-security-group-rules', '--filters', "Name=group-id,Values=$sg",
        '--query', "length(SecurityGroupRules[?SecurityGroupRuleId=='$ruleId'])")
    if ($left.Ok -and $left.Text -eq '0') {
        Write-Host "$(Get-Clock) UTC  Door CLOSED after $elapsed s (measured from this shell, every $poll s)." -ForegroundColor Green
        if ($state -eq 'ENABLED') {
            Write-Host 'Fast robot was ON: see its log group or the e-mail "[fast robot] Door closed..." for its own count.'
        } else {
            Write-Host 'Fast robot was OFF: the compliance robot closed it. AWS Config > Rules > the rule > Remediation status.'
        }
        exit 0
    }
    if ($elapsed -ge $WatchMinutes * 60) {
        Write-Host "$(Get-Clock) UTC  Still OPEN after $WatchMinutes min. Check with .\scripts\status.ps1, or close it yourself:" -ForegroundColor Yellow
        Write-Host "  aws ec2 revoke-security-group-ingress --group-id $sg --security-group-rule-ids $ruleId --region $Region"
        exit 1
    }
    if ($elapsed -ge $nextNews) {
        Write-Host "$(Get-Clock) UTC  still open after $elapsed s..."
        $nextNews += 30
    }
}
