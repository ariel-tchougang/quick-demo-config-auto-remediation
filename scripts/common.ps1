# Shared by the other scripts. Reads nothing and changes nothing by itself.
# Windows PowerShell 5.1 or PowerShell 7. Needs $Region, $AwsProfile and $StackName (the parameters).
$ErrorActionPreference = 'Stop'
$Root = Split-Path $PSScriptRoot -Parent
$DemoTag = 'Application=quick-demo-config-auto-remediation'
if (-not (Get-Command aws -ErrorAction SilentlyContinue)) { throw 'The AWS CLI v2 is needed.' }

function Get-AwsArgs {
    $list = @('--region', $Region)
    if ($AwsProfile) { $list += @('--profile', $AwsProfile) }
    return $list
}

function Assert-Ok([string]$What) {
    if ($LASTEXITCODE -ne 0) { throw "$What failed (exit code $LASTEXITCODE)." }
}

# Runs aws with the Region and the profile, text output.
# Returns @{ Ok = $true/$false; Text = 'stdout'; Error = 'stderr' }: the caller decides what to show
# (Windows PowerShell 5.1 turns a redirected stderr into an exception when $ErrorActionPreference is
# Stop, hence Continue in this function only).
function Invoke-AwsText([string[]]$Arguments) {
    $ErrorActionPreference = 'Continue'
    $all = & aws @Arguments --output text @(Get-AwsArgs) 2>&1
    $ok = ($LASTEXITCODE -eq 0)
    $errors = @($all | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] })
    $lines = @($all | Where-Object { $_ -isnot [System.Management.Automation.ErrorRecord] })
    return @{ Ok = $ok; Text = (($lines | Out-String).Trim()); Error = ((@($errors | ForEach-Object { $_.ToString() }) -join ' ').Trim()) }
}

# Same, but throws when the call fails, with the message of the AWS CLI
function Get-AwsText([string[]]$Arguments, [string]$What) {
    $r = Invoke-AwsText $Arguments
    if (-not $r.Ok) { throw "$What failed. $($r.Error)" }
    return $r.Text
}

# Returns the outputs of the stack as a hashtable, or $null when the stack does not exist
function Get-StackOutput([switch]$Quiet) {
    $r = Invoke-AwsText @('cloudformation', 'describe-stacks', '--stack-name', $StackName,
        '--query', 'Stacks[0].Outputs[].[OutputKey,OutputValue]')
    if (-not $r.Ok) {
        if ($Quiet) { return $null }
        throw "Reading the stack $StackName failed. Is it deployed in ${Region}?"
    }
    $result = @{}
    foreach ($line in ($r.Text -split "`r?`n")) {
        $cells = $line -split "`t", 2
        if ($cells.Count -eq 2) { $result[$cells[0]] = $cells[1] }
    }
    return $result
}

function Get-ConsoleUrl([string]$Path) { return "https://$Region.console.aws.amazon.com/$Path" }
