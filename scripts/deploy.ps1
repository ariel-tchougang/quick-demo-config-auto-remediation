<#
Builds the self-closing door (stack self-closing-door): a security group, the fast robot
(EventBridge + Lambda), the compliance robot (AWS Config rule restricted-ssh + SSM remediation).
It first checks the account: an AWS Config recorder (one per account and Region) and a CloudTrail
trail (EventBridge needs one). It creates them only when they are missing, and says so.

  .\scripts\deploy.ps1                                    # eu-west-1, default profile
  .\scripts\deploy.ps1 -Region eu-west-3 -AwsProfile training
  .\scripts\deploy.ps1 -Email trainer@example.com         # the robots' messages by e-mail
  .\scripts\deploy.ps1 -Recorder reuse -Trail create      # override the checks (auto by default)
  .\scripts\deploy.ps1 -FastRobot off                     # start with the fast robot switched off
#>
param(
    [ValidatePattern('^[a-z]{2}(-gov)?-[a-z]+-[0-9]$')]
    [string]$Region = 'eu-west-1',
    [string]$AwsProfile = '',
    [ValidatePattern('^[A-Za-z][A-Za-z0-9-]{0,30}$')]
    [string]$StackName = 'self-closing-door',
    [ValidateSet('auto', 'create', 'reuse')]
    [string]$Recorder = 'auto',
    [ValidateSet('auto', 'create', 'reuse')]
    [string]$Trail = 'auto',
    [ValidatePattern('^$|^[^@\s]+@[^@\s]+\.[^@\s]+$')]
    [string]$Email = '',
    [ValidateSet('', 'on', 'off')]
    [string]$FastRobot = ''
)
. (Join-Path $PSScriptRoot 'common.ps1')

Write-Host "`n== Checking the account in $Region" -ForegroundColor Cyan

# A redeploy must keep what this stack created (otherwise "auto" would see its own recorder)
$ownRecorder = 'false'
$ownTrail = 'false'
$existing = Get-StackOutput -Quiet
if ($null -ne $existing) {
    if ($existing.RecorderCreatedByStack) { $ownRecorder = $existing.RecorderCreatedByStack }
    if ($existing.TrailCreatedByStack) { $ownTrail = $existing.TrailCreatedByStack }
    Write-Host "The stack $StackName exists: update."
}

# --- AWS Config: one customer managed configuration recorder per account and per Region ---------
# Without a name, describe-configuration-recorders returns the customer managed recorder only
# (service-linked recorders of Security Hub, CloudWatch... are not listed and do not count).
$recorderQuery = @(
    'ConfigurationRecorders[0].[name, recordingGroup.allSupported, recordingGroup.recordingStrategy.useOnly,',
    'contains(recordingGroup.resourceTypes || `[]`, ''AWS::EC2::SecurityGroup''),',
    'contains(recordingGroup.exclusionByResourceTypes.resourceTypes || `[]`, ''AWS::EC2::SecurityGroup''),',
    'contains(recordingGroup.resourceTypes || `[]`, ''AWS::Config::ResourceCompliance''),',
    'contains(recordingGroup.exclusionByResourceTypes.resourceTypes || `[]`, ''AWS::Config::ResourceCompliance''),',
    'recordingMode.recordingFrequency,',
    'recordingMode.recordingModeOverrides[?contains(resourceTypes || `[]`, ''AWS::EC2::SecurityGroup'')].recordingFrequency | [0]]'
) -join ' '
if ($ownRecorder -eq 'true') {
    $createRecorder = 'true'
    Write-Host 'AWS Config recorder: the one this stack created (kept).'
} else {
    $text = Get-AwsText @('configservice', 'describe-configuration-recorders', '--query', $recorderQuery) `
        'Reading the AWS Config recorders (permission config:DescribeConfigurationRecorders?)'
    $r = $text -split "`t"
    $rName = $r[0]
    if (-not $rName -or $rName -eq 'None') {
        if ($Recorder -eq 'reuse') { throw "-Recorder reuse: there is no AWS Config recorder in $Region." }
        $channel = Get-AwsText @('configservice', 'describe-delivery-channels', '--query', 'DeliveryChannels[0].name') `
            'Reading the AWS Config delivery channels'
        if ($channel -and $channel -ne 'None') {
            throw "A delivery channel ($channel) exists without a recorder in $Region. Delete it, or set up AWS Config by hand, then use -Recorder reuse."
        }
        $createRecorder = 'true'
        Write-Host "AWS Config recorder: none in $Region -> the stack creates one (security groups and compliance history only)."
    } else {
        if ($Recorder -eq 'create') {
            throw "-Recorder create: the recorder $rName already exists. Only one per account and Region: use -Recorder reuse."
        }
        $createRecorder = 'false'
        $all, $strategy, $sgIn, $sgOut, $rcIn, $rcOut, $frequency, $sgFrequency = $r[1..8]
        if ($strategy -eq 'ALL_SUPPORTED_RESOURCE_TYPES' -or ($strategy -ne 'EXCLUSION_BY_RESOURCE_TYPES' -and $all -eq 'True')) {
            $sgRecorded = $true; $rcRecorded = $true
        } elseif ($strategy -eq 'EXCLUSION_BY_RESOURCE_TYPES') {
            $sgRecorded = ($sgOut -ne 'True'); $rcRecorded = ($rcOut -ne 'True')
        } else {
            $sgRecorded = ($sgIn -eq 'True'); $rcRecorded = ($rcIn -eq 'True')
        }
        if (-not $sgRecorded) {
            throw "The AWS Config recorder $rName does not record AWS::EC2::SecurityGroup. Add that type to it (AWS Config > Settings), or use another Region. This script never changes your recorder."
        }
        if (-not $sgFrequency -or $sgFrequency -eq 'None') { $sgFrequency = $frequency }
        if ($sgFrequency -eq 'DAILY') {
            Write-Warning "The recorder $rName records security groups DAILY: AWS Config would see the open door the next day only. Act 2 needs CONTINUOUS recording."
        }
        if (-not $rcRecorded) {
            Write-Warning "The recorder $rName does not record AWS::Config::ResourceCompliance: the resource timeline will show no compliance events (the rule and the remediation still work)."
        }
        $status = Invoke-AwsText @('configservice', 'describe-configuration-recorder-status',
            '--configuration-recorder-names', $rName, '--query', 'ConfigurationRecordersStatus[0].recording')
        $recording = if ($status.Ok) { $status.Text } else { 'unknown' }
        if ($recording -ne 'True') { Write-Warning "The recorder $rName is not recording (status: $recording): start it before class." }
        Write-Host "AWS Config recorder: $rName exists and records security groups -> reused, left untouched."
    }
}

# --- CloudTrail: EventBridge receives "AWS API Call via CloudTrail" only if a trail logs -----------
if ($ownTrail -eq 'true') {
    $createTrail = 'true'
    Write-Host 'CloudTrail trail: the one this stack created (kept).'
} elseif ($Trail -eq 'create') {
    $createTrail = 'true'
    Write-Host "CloudTrail trail: -Trail create -> the stack creates one (management events, $Region only)."
} elseif ($Trail -eq 'reuse') {
    $createTrail = 'false'
    Write-Host 'CloudTrail trail: -Trail reuse -> not checked.'
} else {
    $trails = Get-AwsText @('cloudtrail', 'describe-trails', '--query', "trailList[?IsMultiRegionTrail || HomeRegion=='$Region'].TrailARN") `
        'Reading the CloudTrail trails (permission cloudtrail:DescribeTrails?)'
    $logging = ''
    $unknown = ''
    foreach ($arn in ($trails -split '\s+')) {
        if (-not $arn -or $arn -eq 'None') { continue }
        $s = Invoke-AwsText @('cloudtrail', 'get-trail-status', '--name', $arn, '--query', 'IsLogging')
        if ($s.Ok) {
            if ($s.Text -eq 'True') { $logging = $arn; break }
        } else {
            $unknown = $arn # an organization trail seen from a member account, for example
        }
    }
    if ($logging) {
        $createTrail = 'false'
        Write-Host "CloudTrail trail: $(($logging -split '/')[-1]) logs in $Region -> reused."
    } elseif ($unknown) {
        $createTrail = 'false'
        Write-Warning "CloudTrail trail: $(($unknown -split '/')[-1]) covers $Region but its status cannot be read (organization trail?). Reused: check in rehearsal that the fast robot reacts, otherwise redeploy with -Trail create."
    } else {
        $createTrail = 'true'
        Write-Host "CloudTrail trail: none logs in $Region -> the stack creates one (management events, $Region only)."
    }
}

$parameters = @("CreateRecorder=$createRecorder", "CreateTrail=$createTrail")
if ($Email) { $parameters += "NotificationEmail=$Email" }
if ($FastRobot -eq 'on') { $parameters += 'FastRobotState=ENABLED' }
if ($FastRobot -eq 'off') { $parameters += 'FastRobotState=DISABLED' }

Write-Host "`n== Building the self-closing door: stack $StackName in $Region (about 3 minutes)" -ForegroundColor Cyan
aws cloudformation deploy --template-file (Join-Path $Root 'template.yaml') --stack-name $StackName `
    --capabilities CAPABILITY_IAM --tags $DemoTag --no-fail-on-empty-changeset `
    --parameter-overrides @parameters @(Get-AwsArgs)
Assert-Ok "Deploying $StackName (see the Events tab of the stack in the CloudFormation console)"

$o = Get-StackOutput
$sg = $o.SecurityGroupId
$state = Invoke-AwsText @('events', 'describe-rule', '--name', $o.FastRobotRuleName, '--query', 'State')
$stateText = if ($state.Ok) { $state.Text } else { 'unknown' }
$p = if ($AwsProfile) { " -AwsProfile $AwsProfile" } else { '' }
$logsPath = $o.FastRobotLogGroup -replace '/', '$252F'
Write-Host "`n== Ready" -ForegroundColor Green
Write-Host "The door:            $sg ($($o.SecurityGroupName)): SSH from 203.0.113.0/24 only, COMPLIANT"
Write-Host "Fast robot:          EventBridge rule $($o.FastRobotRuleName) is $stateText -> Lambda $($o.FastRobotFunctionName)"
Write-Host "Compliance robot:    AWS Config rule $($o.ConfigRuleName) -> $($o.RemediationDocument) (automatic)"
Write-Host "Recorder / trail:    created by the stack: $createRecorder / $createTrail"
if ($Email) { Write-Host "E-mail:              confirm the subscription sent to $Email (AWS Notifications) BEFORE class" }
Write-Host ''
Write-Host "Security group:      $(Get-ConsoleUrl "ec2/home?region=$Region#SecurityGroup:groupId=$sg")"
Write-Host "Fast robot rule:     $(Get-ConsoleUrl "events/home?region=$Region#/eventbus/default/rules/$($o.FastRobotRuleName)")"
Write-Host "Fast robot logs:     $(Get-ConsoleUrl "cloudwatch/home?region=$Region#logsV2:log-groups/log-group/$logsPath")"
Write-Host "Config rule:         $(Get-ConsoleUrl "config/home?region=$Region#/rules/details?configRuleName=$($o.ConfigRuleName)")"
Write-Host "Config resource:     $(Get-ConsoleUrl "config/home?region=$Region#/resources/details?resourceId=$sg&resourceType=AWS::EC2::SecurityGroup")"
Write-Host ''
Write-Host 'Wait until the Config rule shows the group as Compliant (first evaluation, a few minutes), then rehearse:'
Write-Host "  .\scripts\open-door.ps1 -Region $Region$p     # opens 22 to the world and times the robot"
Write-Host "  .\scripts\robot.ps1 off -Region $Region$p     # fast robot off (act 2), 'on' to switch it back"
Write-Host "  .\scripts\status.ps1 -Region $Region$p        # both robots at a glance"
Write-Host "After class:          .\scripts\cleanup.ps1 -Region $Region$p"
