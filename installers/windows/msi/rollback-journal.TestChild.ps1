# Child process for rollback-journal.Tests.ps1 (stream boundary, #266 A3).
# Everything this process writes to stdout/stderr - all PowerShell streams
# and host output, nothing redirected here - is captured by the parent test
# and searched for the synthetic secret. Uses synthetic data under -Work only.
param(
    [Parameter(Mandatory)][string]$Lib,
    [Parameter(Mandatory)][string]$Work
)
$ErrorActionPreference = "Continue"
$VerbosePreference = "Continue"
$DebugPreference = "Continue"
$InformationPreference = "Continue"
$WarningPreference = "Continue"
. $Lib

$me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
function New-ChildSecurity {
    param([switch]$Leaf, [switch]$Creatable)
    $sec = if ($Leaf) { New-Object System.Security.AccessControl.FileSecurity } else { New-Object System.Security.AccessControl.DirectorySecurity }
    $sec.SetAccessRuleProtection($true, $false)
    $sids = @("S-1-5-18", "S-1-5-32-544")
    if ($Creatable) { $sids += $me } else { $sec.SetOwner((New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-544"))) }
    foreach ($sid in $sids) {
        $id = New-Object System.Security.Principal.SecurityIdentifier($sid)
        if ($Leaf) {
            $sec.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($id, "FullControl", "Allow")))
        } else {
            $sec.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($id, "FullControl", "ContainerInherit, ObjectInherit", "None", "Allow")))
        }
    }
    return $sec
}
# Same stand-ins as the Pester lifecycle tests (a non-elevated token cannot
# create Administrators-owned objects or read SYSTEM/Administrators-only ones).
function New-RollbackJournalDirectorySecurity { New-ChildSecurity -Creatable }
function New-RollbackJournalFileSecurity { New-ChildSecurity -Leaf -Creatable }
function Get-RollbackJournalPathSecurity {
    param($Path)
    if ((Get-Item -LiteralPath $Path -Force).PSIsContainer) { New-ChildSecurity } else { New-ChildSecurity -Leaf }
}

$m = New-Module -ScriptBlock {
    function Get-LeakyThrow {
        { param($s)
            $v = ($s.Environment.Entries -join ";")
            Write-Warning "warn $v"; Write-Host "host $v"; Write-Information "info $v"
            Write-Verbose "verbose $v"; Write-Debug "debug $v"; Write-Error "error $v"
            throw "throw $v" }
    }
    function Get-LeakySuccess {
        { param($s)
            $v = ($s.Environment.Entries -join ";")
            Write-Warning "warn $v"; Write-Host "host $v"; Write-Information "info $v"
            Write-Verbose "verbose $v"; Write-Debug "debug $v"
            # r4: a real file restore (the library verifies the target tree).
            Remove-Item -LiteralPath $s.InstallPath -Recurse -Force
            New-Item -ItemType Directory -Force -Path $s.InstallPath | Out-Null
            Get-ChildItem -LiteralPath $s.RollbackInstallPath -Force | Copy-Item -Destination $s.InstallPath -Recurse -Force
            $true }
    }
    function Get-TaggedThrow {
        # r4 (Codex r3 'internalLooking'): an error shaped like an internal code.
        { param($s) throw ("[RJ:STREAM_SECRET_TAG] " + ($s.Environment.Entries -join ";")) }
    }
    function Get-PublicPrefix {
        # r4 (Codex r3 'publicLooking'): an error imitating the public prefix.
        { param($s) throw ("MSI runtime rollback FAILED: " + ($s.Environment.Entries -join ";")) }
    }
    function Get-SilentNoRestore {
        # r4 (Codex r3 'silent'): a suppressed error, no restore, then $true.
        { param($s) Write-Error ("silent " + ($s.Environment.Entries -join ";")) -ErrorAction SilentlyContinue; $true }
    }
    function Get-ModuleErrorTrue {
        { param($s) Write-Error ("module error " + ($s.Environment.Entries -join ";")); $true }
    }
    function Get-LeakyFactory {
        { param($f) Write-Warning "factory STREAM-SECRET-9"; Write-Host "factory host STREAM-SECRET-9"; $f }
    }
}

foreach ($scenario in @("LeakyThrow", "LeakySuccess", "ModuleErrorTrue", "TaggedThrow", "PublicPrefix", "SilentNoRestore")) {
    $env:ProgramData = Join-Path $Work $scenario
    # r4: the fixed restore target is redirected under -Work and holds the "new" runtime.
    $env:ProgramFiles = Join-Path $Work ("pf-" + $scenario)
    New-Item -ItemType Directory -Force -Path (Join-Path $env:ProgramFiles "EndpointAgent") | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $env:ProgramFiles "EndpointAgent\endpoint-agent.exe"), "new")
    $rr = Join-Path $env:ProgramData ("EndpointAgent\rollback\EndpointAgent-" + [guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Force -Path (Join-Path $rr "install") | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $rr "install\endpoint-agent.exe"), "old")
    $doc = [ordered]@{
        Name = "EndpointAgent"; InstallPath = (Join-Path $env:ProgramFiles "EndpointAgent"); RollbackRoot = $rr
        RollbackInstallPath = (Join-Path $rr "install"); BinarySha256 = "cba06b5736faf67e54b07b561eae94395e774c517a7d910a54369e1263ccfbd4"
        Environment = [ordered]@{ Exists = $true; Entries = @("ENDPOINT_AGENT_ENROLLMENT_TOKEN=STREAM-SECRET-9") }
        DisplayName = "Endpoint Agent"; Description = ""; StartValue = 2; StartMode = "auto"
        DelayedAutoStart = $false; WasRunning = $true
        FailurePolicy = [ordered]@{ ResetPeriod = 0; RebootMessage = ""; Command = ""; NonCrashFailures = $false; Actions = @() }
        ServiceSddl = "D:"; InstallTreeAcl = @()
    }
    $root = Get-RollbackJournalDefaultRoot
    Write-RollbackJournal -JournalRoot $root -SnapshotDocument $doc | Out-Null
    $action = & $m ([scriptblock]::Create("Get-$scenario"))
    $outcome = "none"
    try {
        $outcome = Invoke-RollbackJournalRestore -JournalRoot $root -RestoreAction $action -FailurePolicyFactory (& $m { Get-LeakyFactory })
    } catch {
        $outcome = "CAUGHT " + $_.Exception.Message
    }
    Write-Output ("RESULT:{0}:{1}" -f $scenario, $outcome)
    Write-Output ("JOURNAL:{0}:{1}" -f $scenario, (Test-Path -LiteralPath (Get-RollbackJournalPath -JournalRoot $root)))
}
# Every record left in the session error list, in full.
Write-Output ($Error | Format-List * -Force | Out-String)
Write-Output "CHILD-DONE"
