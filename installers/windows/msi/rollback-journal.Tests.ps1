# platform-agent#266 MSI runtime rollback journal tests (Pester 3.x/4.x legacy
# Should syntax, Windows PowerShell 5.1).
#
# Scope: the journal persistence layer only - snapshot <-> document fidelity,
# DPAPI LocalMachine protection, SYSTEM/Administrators-only ACL policy, commit
# cleanup, and rollback fault injection (restore failure keeps protected
# evidence and fails loudly without secret disclosure). The WiX rollback/commit
# custom-action wiring and the MSI-level fault injection are NOT covered here.

. (Join-Path $PSScriptRoot "rollback-journal.ps1")

# Same AST import pattern as install.Tests.ps1: never dot-source install.ps1.
$script:installSource = Get-Content -LiteralPath (Join-Path $PSScriptRoot "..\install.ps1") -Raw
$installTokens = $null
$installParseErrors = $null
$script:installAst = [System.Management.Automation.Language.Parser]::ParseInput(
    $script:installSource, [ref]$installTokens, [ref]$installParseErrors)
if ($installParseErrors -and $installParseErrors.Count -gt 0) {
    throw "rollback-journal test import failed: install.ps1 has parser errors"
}
function Import-InstallHelper {
    param([string]$Name)
    $functionAst = $script:installAst.Find({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $Name
    }, $true)
    if ($null -eq $functionAst) { throw "Helper '$Name' not found in install.ps1" }
    Invoke-Expression ($functionAst.Extent.Text -replace "^function\s+$([regex]::Escape($Name))\b", "function script:$Name")
}
Import-InstallHelper -Name "Get-FileSystemAclCanonical"
Import-InstallHelper -Name "Get-InstallTreeAclSnapshot"
Import-InstallHelper -Name "Initialize-ServiceFailurePolicyNative"
Initialize-ServiceFailurePolicyNative

$script:isElevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)

# Secret-looking Environment values, including delimiter, quote and Unicode.
$script:secretToken = "hmac-SECRET-7f3a9c1e5b2d4f60;quoted=""x"";tail"
$script:secretUnicode = "parola-" + [string][char]0x015F + [string][char]0x011F + [string][char]0x0130 + "-gizli-91"

function New-TestSnapshot {
    param([string]$ProgramDataRoot)

    $installPath = Join-Path $ProgramDataRoot "install-under-test"
    New-Item -ItemType Directory -Force -Path (Join-Path $installPath "sub") | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $installPath "endpoint-agent.exe"), "old-binary")
    [System.IO.File]::WriteAllText((Join-Path $installPath "sub\policy.json"), "{}")
    $rollbackRoot = Join-Path $ProgramDataRoot ("EndpointAgent\rollback\EndpointAgent-" + [guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Force -Path (Join-Path $rollbackRoot "install") | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $rollbackRoot "install\endpoint-agent.exe"), "old-binary")

    $policy = New-Object EndpointAgentInstaller.ServiceFailurePolicy
    $policy.ResetPeriod = 86400
    $policy.RebootMessage = "reboot; ""now"""
    $policy.Command = ""
    $policy.NonCrashFailures = $true
    $a1 = New-Object EndpointAgentInstaller.ServiceFailureAction; $a1.Type = 1; $a1.Delay = 5000
    $a2 = New-Object EndpointAgentInstaller.ServiceFailureAction; $a2.Type = 1; $a2.Delay = 30000
    $policy.Actions = [EndpointAgentInstaller.ServiceFailureAction[]]@($a1, $a2)

    return [pscustomobject]@{
        Name                = "EndpointAgent"
        InstallPath         = $installPath
        RollbackRoot        = $rollbackRoot
        RollbackInstallPath = (Join-Path $rollbackRoot "install")
        # r4: the real SHA-256 of the payload binary ("old-binary"); the
        # library now verifies the payload and the restored target against it.
        BinarySha256        = "88a7a16419fe6663dd2eb62912b2eb4c5a5d58fb7f024d0d94bf0548e3c35836"
        Environment         = [pscustomobject]@{
            Exists  = $true
            Entries = @(
                "ENDPOINT_AGENT_API_URL=https://testai.acik.com/api/v1/endpoint-agent",
                "ENDPOINT_AGENT_ENROLLMENT_TOKEN=$($script:secretToken)",
                "ENDPOINT_AGENT_NOTE=$($script:secretUnicode)",
                "ENDPOINT_AGENT_EMPTY=",
                "ENDPOINT_AGENT_PIN=k9z"
            )
        }
        DisplayName         = "Endpoint Agent"
        Description         = "desc; with ""quotes"" and " + [string][char]0x00E7
        StartValue          = 2
        StartMode           = "delayed-auto"
        DelayedAutoStart    = $true
        WasRunning          = $true
        FailurePolicy       = $policy
        ServiceSddl         = "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)"
        InstallTreeAcl      = @(Get-InstallTreeAclSnapshot -Path $installPath)
    }
}

function New-TestSecurityWithOwner {
    # In-memory descriptors for the ACL policy tests and for the lifecycle
    # tests' stubbed Get-RollbackJournalPathSecurity.
    # Built independently of the library's factories (which some tests stub).
    param([string]$OwnerSid = "S-1-5-32-544", [switch]$Leaf)
    $sec = if ($Leaf) { New-Object System.Security.AccessControl.FileSecurity } else { New-Object System.Security.AccessControl.DirectorySecurity }
    $sec.SetOwner((New-Object System.Security.Principal.SecurityIdentifier($OwnerSid)))
    $sec.SetAccessRuleProtection($true, $false)
    foreach ($sid in @("S-1-5-18", "S-1-5-32-544")) {
        $id = New-Object System.Security.Principal.SecurityIdentifier($sid)
        if ($Leaf) {
            $sec.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($id, "FullControl", "Allow")))
        } else {
            $sec.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($id, "FullControl", "ContainerInherit, ObjectInherit", "None", "Allow")))
        }
    }
    return $sec
}

function New-TestCreatableSecurity {
    # Descriptor a NON-elevated token can create objects with: protected,
    # SYSTEM + Administrators + the current user, no owner (token default).
    # Used only to stand in for the library's descriptor factories.
    param([switch]$Leaf)
    $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $sec = if ($Leaf) { New-Object System.Security.AccessControl.FileSecurity } else { New-Object System.Security.AccessControl.DirectorySecurity }
    $sec.SetAccessRuleProtection($true, $false)
    foreach ($sid in @("S-1-5-18", "S-1-5-32-544", $me)) {
        $id = New-Object System.Security.Principal.SecurityIdentifier($sid)
        if ($Leaf) {
            $sec.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($id, "FullControl", "Allow")))
        } else {
            $sec.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($id, "FullControl", "ContainerInherit, ObjectInherit", "None", "Allow")))
        }
    }
    return $sec
}

function Get-TestRealAclState {
    # The REAL descriptor on disk (not the stubbed reader): protected flag,
    # whether any ACE is inherited, and the sorted principal SIDs.
    param([string]$Path)
    $acl = Get-Acl -LiteralPath $Path
    $rules = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
    return [pscustomobject]@{
        Protected = [bool]$acl.AreAccessRulesProtected
        Inherited = [bool](@($rules | Where-Object { $_.IsInherited }).Count -gt 0)
        Sids      = ((@($rules | ForEach-Object { $_.IdentityReference.Value }) | Sort-Object -Unique) -join ",")
    }
}

function Restore-TestInstallTree {
    # What install.ps1 Restore-ServiceReplacementSnapshot does to the files:
    # remove the target tree, recreate it, copy the payload's install tree in.
    param($Snapshot)
    if (Test-Path -LiteralPath $Snapshot.InstallPath) {
        Remove-Item -LiteralPath $Snapshot.InstallPath -Recurse -Force
    }
    New-Item -ItemType Directory -Force -Path $Snapshot.InstallPath | Out-Null
    Get-ChildItem -LiteralPath $Snapshot.RollbackInstallPath -Force -ErrorAction Stop |
        Copy-Item -Destination $Snapshot.InstallPath -Recurse -Force
}

function Get-TestNewErrorText {
    # Full text of every $Error record that is not in the given snapshot.
    param([object[]]$Before)
    $set = New-Object 'System.Collections.Generic.HashSet[object]'
    foreach ($r in @($Before)) { [void]$set.Add($r) }
    $new = @($global:Error | Where-Object { -not $set.Contains($_) })
    # Wide rendering (no line wrap splitting a value) plus every exception
    # message in each inner-exception chain, verbatim.
    $parts = @(($new | Format-List * -Force | Out-String -Width 8192))
    foreach ($r in $new) {
        $e = $r.Exception
        while ($null -ne $e) { $parts += [string]$e.Message; $e = $e.InnerException }
    }
    return [pscustomobject]@{ Count = $new.Count; Text = ($parts -join "`n") }
}

function New-TestJunction {
    param([string]$Link, [string]$Target)
    New-Item -ItemType Directory -Force -Path $Target | Out-Null
    cmd /c mklink /J "$Link" "$Target" | Out-Null
    if (-not (Test-Path -LiteralPath $Link)) { throw "junction could not be created: $Link" }
}

Describe "Rollback journal snapshot document (#266)" {
    It "round-trips every restore-relevant field through JSON, including ACLs and the native failure policy" {
        $snapshot = New-TestSnapshot -ProgramDataRoot $TestDrive
        $doc = ConvertTo-RollbackJournalSnapshotDocument -Snapshot $snapshot
        $json = ConvertTo-Json -InputObject $doc -Depth 12 -Compress
        $back = ConvertFrom-RollbackJournalSnapshotDocument `
            -Document ($json | ConvertFrom-Json) `
            -FailurePolicyFactory { param($f) ConvertTo-NativeServiceFailurePolicy -Fields $f }

        foreach ($p in @("Name", "InstallPath", "RollbackRoot", "RollbackInstallPath", "BinarySha256",
                         "DisplayName", "Description", "StartValue", "StartMode", "DelayedAutoStart",
                         "WasRunning", "ServiceSddl")) {
            "$p=$($back.$p)" | Should BeExactly "$p=$($snapshot.$p)"
        }
        $back.Environment.Exists | Should Be $true
        ($back.Environment.Entries -join "`0") | Should BeExactly ($snapshot.Environment.Entries -join "`0")
        $back.FailurePolicy.GetType().FullName | Should Be "EndpointAgentInstaller.ServiceFailurePolicy"
        [EndpointAgentInstaller.ServiceFailurePolicyNative]::Canonical($back.FailurePolicy) |
            Should BeExactly ([EndpointAgentInstaller.ServiceFailurePolicyNative]::Canonical($snapshot.FailurePolicy))
        @($back.InstallTreeAcl).Count | Should Be @($snapshot.InstallTreeAcl).Count
        foreach ($orig in $snapshot.InstallTreeAcl) {
            $match = @($back.InstallTreeAcl | Where-Object { $_.RelativePath -eq $orig.RelativePath })
            $match.Count | Should Be 1
            $match[0].Acl.GetType() | Should Be $orig.Acl.GetType()
            Get-FileSystemAclCanonical -Acl $match[0].Acl | Should BeExactly $orig.CanonicalAcl
        }
    }

    It "keeps an absent Environment absent" {
        $snapshot = New-TestSnapshot -ProgramDataRoot $TestDrive
        $snapshot.Environment = [pscustomobject]@{ Exists = $false; Entries = @() }
        $doc = ConvertTo-RollbackJournalSnapshotDocument -Snapshot $snapshot
        $back = ConvertFrom-RollbackJournalSnapshotDocument -Document ((ConvertTo-Json -InputObject $doc -Depth 12) | ConvertFrom-Json)
        $back.Environment.Exists | Should Be $false
        @($back.Environment.Entries).Count | Should Be 0
    }
}

Describe "Rollback journal protection and ACL policy (#266)" {
    It "builds a protected SYSTEM/Administrators-only DACL" {
        $sec = New-RollbackJournalDirectorySecurity
        Test-RollbackJournalSecurity -Security $sec | Should Be $true
        $sids = @($sec.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) | ForEach-Object { $_.IdentityReference.Value } | Sort-Object)
        ($sids -join ",") | Should Be "S-1-5-18,S-1-5-32-544"
    }

    It "rejects an inheritable, a wider and a deny DACL" {
        $unprotected = New-RollbackJournalDirectorySecurity
        $unprotected.SetAccessRuleProtection($false, $true)
        Test-RollbackJournalSecurity -Security $unprotected | Should Be $false

        $wider = New-RollbackJournalDirectorySecurity
        $wider.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
            (New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-545")), "Read", "Allow")))
        Test-RollbackJournalSecurity -Security $wider | Should Be $false

        $deny = New-RollbackJournalDirectorySecurity
        $deny.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
            (New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-544")), "Write", "Deny")))
        Test-RollbackJournalSecurity -Security $deny | Should Be $false
    }

    It "requires owner SYSTEM or Administrators (r2: Codex P1 ACL/ownership)" {
        Test-RollbackJournalSecurity -Security (New-TestSecurityWithOwner -OwnerSid "S-1-5-18") | Should Be $true
        Test-RollbackJournalSecurity -Security (New-TestSecurityWithOwner -OwnerSid "S-1-5-32-544") | Should Be $true
        Test-RollbackJournalSecurity -Security (New-TestSecurityWithOwner -OwnerSid "S-1-5-32-545") | Should Be $false
        Test-RollbackJournalSecurity -Security (New-TestSecurityWithOwner -OwnerSid "S-1-5-11") | Should Be $false
        Test-RollbackJournalSecurity -Security (New-TestSecurityWithOwner -OwnerSid "S-1-5-32-545" -Leaf) -Leaf | Should Be $false
    }

    It "requires both principals, FullControl and container+object inheritance on the directory" {
        $sidT = [System.Security.Principal.SecurityIdentifier]
        $readOnlySystem = New-Object System.Security.AccessControl.DirectorySecurity
        $readOnlySystem.SetOwner((New-Object $sidT "S-1-5-18"))
        $readOnlySystem.SetAccessRuleProtection($true, $false)
        $readOnlySystem.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object $sidT "S-1-5-18"), "Read", "Allow")))
        Test-RollbackJournalSecurity -Security $readOnlySystem | Should Be $false

        $onlySystem = New-Object System.Security.AccessControl.DirectorySecurity
        $onlySystem.SetOwner((New-Object $sidT "S-1-5-18"))
        $onlySystem.SetAccessRuleProtection($true, $false)
        $onlySystem.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object $sidT "S-1-5-18"), "FullControl", "ContainerInherit, ObjectInherit", "None", "Allow")))
        Test-RollbackJournalSecurity -Security $onlySystem | Should Be $false

        $noInherit = New-Object System.Security.AccessControl.DirectorySecurity
        $noInherit.SetOwner((New-Object $sidT "S-1-5-32-544"))
        $noInherit.SetAccessRuleProtection($true, $false)
        foreach ($sid in @("S-1-5-18", "S-1-5-32-544")) {
            $noInherit.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object $sidT $sid), "FullControl", "Allow")))
        }
        Test-RollbackJournalSecurity -Security $noInherit | Should Be $false

        $readAdmins = New-RollbackJournalDirectorySecurity
        $readAdmins.RemoveAccessRuleAll((New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object $sidT "S-1-5-32-544"), "FullControl", "Allow")))
        $readAdmins.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object $sidT "S-1-5-32-544"), "ReadAndExecute", "ContainerInherit, ObjectInherit", "None", "Allow")))
        Test-RollbackJournalSecurity -Security $readAdmins | Should Be $false

        # A third principal is refused even with FullControl and correct inheritance.
        $foreignFull = New-RollbackJournalDirectorySecurity
        $foreignFull.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object $sidT "S-1-5-32-545"), "FullControl", "ContainerInherit, ObjectInherit", "None", "Allow")))
        Test-RollbackJournalSecurity -Security $foreignFull | Should Be $false
        $foreignLeaf = New-RollbackJournalFileSecurity
        $foreignLeaf.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object $sidT "S-1-1-0"), "FullControl", "Allow")))
        Test-RollbackJournalSecurity -Security $foreignLeaf -Leaf | Should Be $false

        # Two principals, but one of them is not SYSTEM/Administrators.
        $swapped = New-Object System.Security.AccessControl.DirectorySecurity
        $swapped.SetOwner((New-Object $sidT "S-1-5-18"))
        $swapped.SetAccessRuleProtection($true, $false)
        foreach ($sid in @("S-1-5-18", "S-1-5-32-545")) {
            $swapped.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object $sidT $sid), "FullControl", "ContainerInherit, ObjectInherit", "None", "Allow")))
        }
        Test-RollbackJournalSecurity -Security $swapped | Should Be $false
    }

    It "accepts the file descriptor the layer creates and rejects a wider or partial file DACL" {
        Test-RollbackJournalSecurity -Security (New-RollbackJournalFileSecurity) -Leaf | Should Be $true
        $wider = New-RollbackJournalFileSecurity
        $wider.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
            (New-Object System.Security.Principal.SecurityIdentifier("S-1-1-0")), "Read", "Allow")))
        Test-RollbackJournalSecurity -Security $wider -Leaf | Should Be $false
        $partial = New-RollbackJournalFileSecurity
        $partial.RemoveAccessRuleAll((New-Object System.Security.AccessControl.FileSystemAccessRule(
            (New-Object System.Security.Principal.SecurityIdentifier("S-1-5-18")), "FullControl", "Allow")))
        Test-RollbackJournalSecurity -Security $partial -Leaf | Should Be $false
    }

    It "REAL descriptors end to end: anchor, journal directory and journal file are Administrators-owned, protected, SYSTEM/Administrators-only (elevated runner; on CI a non-elevated runner FAILS)" -Skip:(-not ($script:isElevated -or $env:CI -eq "true")) {
        if (-not $script:isElevated) {
            throw "CI runner is not elevated: the real ACL evidence for the rollback journal is missing"
        }
        $saved = $env:ProgramData
        try {
            $env:ProgramData = Join-Path $TestDrive ("pd-real-" + [guid]::NewGuid().ToString("N"))
            New-Item -ItemType Directory -Force -Path $env:ProgramData | Out-Null
            $anchor = Get-RollbackJournalAnchor
            New-RollbackJournalDirectory -Path $anchor
            $root = Get-RollbackJournalDefaultRoot
            $doc = [ordered]@{
                Name = "EndpointAgent"; InstallPath = (Get-RollbackJournalRestoreTarget)
                RollbackRoot = (Join-Path $env:ProgramData "EndpointAgent\rollback\EndpointAgent-real")
                RollbackInstallPath = (Join-Path $env:ProgramData "EndpointAgent\rollback\EndpointAgent-real\install")
                BinarySha256 = ("a" * 64); Environment = [ordered]@{ Exists = $true; Entries = @("A=b") }
                DisplayName = "Endpoint Agent"; Description = ""; StartValue = 2; StartMode = "auto"
                DelayedAutoStart = $false; WasRunning = $true
                FailurePolicy = [ordered]@{ ResetPeriod = 0; RebootMessage = ""; Command = ""; NonCrashFailures = $false; Actions = @() }
                ServiceSddl = "D:"; InstallTreeAcl = @()
            }
            Write-RollbackJournal -JournalRoot $root -SnapshotDocument $doc | Out-Null
            $sidType = [System.Security.Principal.SecurityIdentifier]
            foreach ($p in @($anchor, $root)) {
                $acl = Get-Acl -LiteralPath $p
                $acl.GetOwner($sidType).Value | Should Be "S-1-5-32-544"
                $acl.AreAccessRulesProtected | Should Be $true
                Test-RollbackJournalSecurity -Security $acl | Should Be $true
            }
            $file = Get-RollbackJournalPath -JournalRoot $root
            $facl = Get-Acl -LiteralPath $file
            $facl.GetOwner($sidType).Value | Should Be "S-1-5-32-544"
            $facl.AreAccessRulesProtected | Should Be $true
            @($facl.GetAccessRules($true, $true, $sidType) | Where-Object { $_.IsInherited }).Count | Should Be 0
            Test-RollbackJournalSecurity -Security $facl -Leaf | Should Be $true
            (Read-RollbackJournal -JournalRoot $root).Name | Should Be "EndpointAgent"
            Complete-RollbackJournalCommit -JournalRoot $root | Should Be "committed"
        } finally {
            $env:ProgramData = $saved
        }
    }

    It "DPAPI LocalMachine payload round-trips and does not contain the plaintext" {
        $json = '{"k":"' + $script:secretUnicode + '"}'
        $payload = Protect-RollbackJournalPayload -Json $json
        $payload | Should Not Match ([regex]::Escape("parola"))
        ([System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($payload))) | Should Not Match "gizli"
        Unprotect-RollbackJournalPayload -Payload $payload | Should BeExactly $json
    }

    It "fails closed on a tampered or non-base64 payload" {
        $payload = Protect-RollbackJournalPayload -Json '{"a":1}'
        $bytes = [Convert]::FromBase64String($payload)
        $bytes[$bytes.Length - 5] = $bytes[$bytes.Length - 5] -bxor 0xFF
        { Unprotect-RollbackJournalPayload -Payload ([Convert]::ToBase64String($bytes)) } | Should Throw "cannot be decrypted"
        { Unprotect-RollbackJournalPayload -Payload "%%%not-base64%%%" } | Should Throw "not valid base64"
    }
}

Describe "Rollback journal lifecycle and fault injection (#266)" {
    # Creating objects owned by Administrators needs an elevated token, and the
    # real descriptor would lock a non-elevated runner out of TestDrive. So only
    # these three are stubbed here: the two descriptor factories return a
    # protected descriptor that also lets the current user in (creation itself
    # is REAL: CreateDirectory/FileStream with that descriptor), and reading a
    # descriptor returns a compliant in-memory one. The owner/DACL policy,
    # ancestry, reparse-point checks, payload binding and every other step run
    # for real; the real Administrators-owned descriptors are covered by the
    # elevated test.
    Mock New-RollbackJournalDirectorySecurity { New-TestCreatableSecurity }
    Mock New-RollbackJournalFileSecurity { New-TestCreatableSecurity -Leaf }
    Mock Get-RollbackJournalPathSecurity {
        param($Path)
        if ((Get-Item -LiteralPath $Path -Force).PSIsContainer) { New-TestSecurityWithOwner } else { New-TestSecurityWithOwner -Leaf }
    }
    # r4: the fixed MSI restore target is redirected into TestDrive (it holds
    # the "new" runtime before a restore), so a successful restore must really
    # put the payload's install tree there - the library verifies it.
    Mock Get-RollbackJournalRestoreTarget { $script:target }

    BeforeEach {
        $script:savedProgramData = $env:ProgramData
        $script:pd = Join-Path $TestDrive ("pd-" + [guid]::NewGuid().ToString("N"))
        New-Item -ItemType Directory -Force -Path $script:pd | Out-Null
        $env:ProgramData = $script:pd
        $script:target = Join-Path $script:pd "pf\EndpointAgent"
        New-Item -ItemType Directory -Force -Path $script:target | Out-Null
        [System.IO.File]::WriteAllText((Join-Path $script:target "endpoint-agent.exe"), "new-binary")
        $script:snapshot = New-TestSnapshot -ProgramDataRoot $script:pd
        $script:doc = ConvertTo-RollbackJournalSnapshotDocument -Snapshot $script:snapshot
        # The MSI restore target is fixed; the snapshot's real install tree is
        # still used for the ACL round-trip tests.
        $script:doc.InstallPath = Get-RollbackJournalRestoreTarget
        $script:root = Get-RollbackJournalDefaultRoot
    }
    AfterEach {
        $env:ProgramData = $script:savedProgramData
    }

    It "writes an encrypted journal whose file never contains a raw Environment value" {
        $path = Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc
        Test-Path -LiteralPath $path | Should Be $true
        $raw = [System.IO.File]::ReadAllText($path)
        $raw | Should Not Match ([regex]::Escape("hmac-SECRET"))
        $raw | Should Not Match "gizli"
        $raw | Should Not Match "ENDPOINT_AGENT"
        $envelope = $raw | ConvertFrom-Json
        $envelope.protection | Should BeExactly "DPAPI-LocalMachine"
        @(Get-ChildItem -LiteralPath $script:root -Force | Where-Object { $_.Name -like "journal.tmp-*" }).Count | Should Be 0
        Assert-MockCalled New-RollbackJournalDirectorySecurity -Times 1 -Exactly -Scope It
        Assert-MockCalled Get-RollbackJournalPathSecurity -Times 1 -Exactly -Scope It -ParameterFilter { $Path -eq $script:root }
        Assert-MockCalled Get-RollbackJournalPathSecurity -Times 1 -Exactly -Scope It -ParameterFilter { $Path -eq (Get-RollbackJournalPath -JournalRoot $script:root) }
    }

    It "reads back the exact snapshot document" {
        Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc | Out-Null
        $read = Read-RollbackJournal -JournalRoot $script:root
        ($read.Environment.Entries -join "`0") | Should BeExactly ($script:snapshot.Environment.Entries -join "`0")
        $read.RollbackRoot | Should BeExactly $script:snapshot.RollbackRoot
    }

    It "refuses to overwrite an unresolved journal" {
        Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc | Out-Null
        { Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc } | Should Throw "JOURNAL_EXISTS (stage precheck)"
    }

    It "fails closed on a malformed envelope, wrong format or unsupported version" {
        $path = Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc
        $good = [System.IO.File]::ReadAllText($path)
        [System.IO.File]::WriteAllText($path, "{not json")
        { Read-RollbackJournal -JournalRoot $script:root } | Should Throw "malformed"
        [System.IO.File]::WriteAllText($path, $good.Replace('"version":1', '"version":2'))
        { Read-RollbackJournal -JournalRoot $script:root } | Should Throw "unsupported version"
        [System.IO.File]::WriteAllText($path, $good.Replace("endpoint-agent-msi-rollback-journal", "other-format"))
        { Read-RollbackJournal -JournalRoot $script:root } | Should Throw "unsupported version"
    }

    It "commit removes the journal and the protected rollback payload only after commit is invoked" {
        Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc | Out-Null
        Test-Path -LiteralPath $script:snapshot.RollbackRoot | Should Be $true
        Complete-RollbackJournalCommit -JournalRoot $script:root | Should Be "committed"
        Test-Path -LiteralPath (Get-RollbackJournalPath -JournalRoot $script:root) | Should Be $false
        Test-Path -LiteralPath $script:snapshot.RollbackRoot | Should Be $false
        Complete-RollbackJournalCommit -JournalRoot $script:root | Should Be "no-journal"
    }

    It "never deletes a payload path outside the protected rollback directory" {
        $outside = Join-Path $TestDrive ("outside-" + [guid]::NewGuid().ToString("N"))
        New-Item -ItemType Directory -Force -Path $outside | Out-Null
        $script:doc.RollbackRoot = $outside
        Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc | Out-Null
        { Complete-RollbackJournalCommit -JournalRoot $script:root } | Should Throw "PAYLOAD_OUTSIDE (stage cleanup)"
        Test-Path -LiteralPath $outside | Should Be $true
        Test-Path -LiteralPath (Get-RollbackJournalPath -JournalRoot $script:root) | Should Be $true
    }

    It "successful rollback hands the exact snapshot to the restore action, then removes journal and payload" {
        Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc | Out-Null
        $script:received = $null
        $result = Invoke-RollbackJournalRestore -JournalRoot $script:root `
            -FailurePolicyFactory { param($f) ConvertTo-NativeServiceFailurePolicy -Fields $f } `
            -RestoreAction { param($s) $script:received = $s; Restore-TestInstallTree $s; $true }
        $result | Should Be "restored"
        $script:received.BinarySha256 | Should BeExactly $script:snapshot.BinarySha256
        ($script:received.Environment.Entries -join "`0") | Should BeExactly ($script:snapshot.Environment.Entries -join "`0")
        [EndpointAgentInstaller.ServiceFailurePolicyNative]::Canonical($script:received.FailurePolicy) |
            Should BeExactly ([EndpointAgentInstaller.ServiceFailurePolicyNative]::Canonical($script:snapshot.FailurePolicy))
        Test-Path -LiteralPath (Get-RollbackJournalPath -JournalRoot $script:root) | Should Be $false
        Test-Path -LiteralPath $script:snapshot.RollbackRoot | Should Be $false
    }

    It "FAULT INJECTION: a failing restore keeps protected evidence and fails loudly without disclosing any value (r2: Codex P1)" {
        Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc | Out-Null
        $thrown = $null
        try {
            Invoke-RollbackJournalRestore -JournalRoot $script:root -RestoreAction {
                param($s)
                # A restore step that echoes Environment data (long, short and
                # Unicode values) plus a secret that is not in the journal.
                throw ("sc.exe failed while restoring: " + ($s.Environment.Entries -join " | ") + " | NONENV-TOKEN-777")
            } | Out-Null
        } catch {
            $thrown = $_.Exception.Message
        }
        $thrown | Should Not BeNullOrEmpty
        $thrown | Should Match "MSI runtime rollback FAILED"
        $thrown | Should Match "RESTORE_FAILED \(stage restore\)"
        $marker = Join-Path $script:root "rollback-failed.json"
        Test-Path -LiteralPath $marker | Should Be $true
        $markerText = [System.IO.File]::ReadAllText($marker)
        foreach ($leak in @("hmac-SECRET", "gizli", "k9z", "NONENV-TOKEN-777", "sc.exe", "ENDPOINT_AGENT", $script:pd)) {
            $thrown | Should Not Match ([regex]::Escape($leak))
            $markerText | Should Not Match ([regex]::Escape($leak))
        }
        # The thrown message carries no path or name at all; the marker (inside
        # the protected journal directory) may carry the validated payload leaf
        # name as the operator recovery reference.
        $thrown | Should Not Match ([regex]::Escape((Split-Path -Leaf $script:snapshot.RollbackRoot)))
        ($markerText | ConvertFrom-Json).payloadRef | Should BeExactly (Split-Path -Leaf $script:snapshot.RollbackRoot)
        ($markerText | ConvertFrom-Json).errorCode | Should BeExactly "RESTORE_FAILED"
        ($markerText | ConvertFrom-Json).stage | Should BeExactly "restore"
        Test-Path -LiteralPath (Get-RollbackJournalPath -JournalRoot $script:root) | Should Be $true
        Test-Path -LiteralPath $script:snapshot.RollbackRoot | Should Be $true
        # The retained journal is still readable for operator recovery.
        (Read-RollbackJournal -JournalRoot $script:root).Name | Should Be "EndpointAgent"
    }

    It "FAULT INJECTION: a non-terminating error under the default Continue preference is a failure (r2: Codex P2)" {
        Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc | Out-Null
        $saved = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        $thrown = $null
        try {
            Invoke-RollbackJournalRestore -JournalRoot $script:root -RestoreAction { param($s) Write-Error "restore step failed"; $true } 2>$null | Out-Null
        } catch {
            $thrown = $_.Exception.Message
        } finally {
            $ErrorActionPreference = $saved
        }
        $thrown | Should Match "RESTORE_FAILED"
        Test-Path -LiteralPath (Get-RollbackJournalPath -JournalRoot $script:root) | Should Be $true
        Test-Path -LiteralPath $script:snapshot.RollbackRoot | Should Be $true
        Test-Path -LiteralPath (Join-Path $script:root "rollback-failed.json") | Should Be $true
    }

    It "only an explicit single `$true counts as a confirmed restore (r2: Codex P2)" {
        foreach ($action in @({ param($s) $null = $s }, { param($s) $false }, { param($s) "true" }, { param($s) $true; $true }, { param($s) 1 })) {
            $root = Join-Path $script:pd ("EndpointAgent\msi-rollback-" + [guid]::NewGuid().ToString("N"))
            Write-RollbackJournal -JournalRoot $root -SnapshotDocument $script:doc | Out-Null
            $thrown = $null
            try { Invoke-RollbackJournalRestore -JournalRoot $root -RestoreAction $action | Out-Null } catch { $thrown = $_.Exception.Message }
            $thrown | Should Match "RESTORE_UNCONFIRMED \(stage confirm\)"
            Test-Path -LiteralPath (Get-RollbackJournalPath -JournalRoot $root) | Should Be $true
            Test-Path -LiteralPath $script:snapshot.RollbackRoot | Should Be $true
        }
    }

    It "verifies, and never takes over, a journal directory that already exists (r2: Codex P1)" {
        New-Item -ItemType Directory -Force -Path $script:root | Out-Null
        Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc | Out-Null
        Assert-MockCalled New-RollbackJournalDirectorySecurity -Times 0 -Exactly -Scope It
        Assert-MockCalled Get-RollbackJournalPathSecurity -Times 1 -Exactly -Scope It -ParameterFilter { $Path -eq $script:root }
    }

    It "the file writer itself refuses to replace an existing file when asked not to" {
        New-Item -ItemType Directory -Force -Path $script:root | Out-Null
        $file = Join-Path $script:root "x.bin"
        Write-RollbackJournalFile -Path $file -Bytes ([byte[]](1)) -NoReplace
        { Write-RollbackJournalFile -Path $file -Bytes ([byte[]](2)) -NoReplace } | Should Throw "already exists"
        [System.IO.File]::ReadAllBytes($file)[0] | Should Be 1
        @(Get-ChildItem -LiteralPath $script:root -Force -Filter "journal.tmp-*").Count | Should Be 0
    }

    Context "a rollback payload whose root is not owned by and restricted to SYSTEM/Administrators" {
        Mock Get-RollbackJournalPathSecurity { New-TestSecurityWithOwner -OwnerSid "S-1-5-32-545" } -ParameterFilter { $Path -like "*\EndpointAgent\rollback\EndpointAgent-*" }
        It "is refused by restore before the restore action runs, and by commit; evidence is kept (r2: Codex P1)" {
            Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc | Out-Null
            $script:called = $false
            $thrown = $null
            try { Invoke-RollbackJournalRestore -JournalRoot $script:root -RestoreAction { $script:called = $true; $true } | Out-Null } catch { $thrown = $_.Exception.Message }
            $thrown | Should Match "PATH_UNTRUSTED \(stage payload-check\)"
            $script:called | Should Be $false
            { Complete-RollbackJournalCommit -JournalRoot $script:root } | Should Throw "PATH_UNTRUSTED (stage cleanup)"
            Test-Path -LiteralPath (Get-RollbackJournalPath -JournalRoot $script:root) | Should Be $true
            Test-Path -LiteralPath $script:snapshot.RollbackRoot | Should Be $true
        }
    }

    Context "an existing journal directory owned by another principal" {
        Mock Get-RollbackJournalPathSecurity { New-TestSecurityWithOwner -OwnerSid "S-1-5-32-545" } -ParameterFilter { $Path -like "*\msi-rollback" }
        It "is refused without writing anything into it (r2: Codex P1)" {
            New-Item -ItemType Directory -Force -Path $script:root | Out-Null
            { Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc } | Should Throw "PATH_UNTRUSTED (stage directory)"
            @(Get-ChildItem -LiteralPath $script:root -Force).Count | Should Be 0
        }
    }

    Context "a journal file whose own owner/DACL is not compliant" {
        Mock Get-RollbackJournalPathSecurity { New-TestSecurityWithOwner -OwnerSid "S-1-5-32-545" -Leaf } -ParameterFilter { $Path -like "*\journal.json" -and $script:breakJournalFile }
        It "is refused on read (r2: Codex P1)" {
            $script:breakJournalFile = $false
            Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc | Out-Null
            $script:breakJournalFile = $true
            try {
                { Read-RollbackJournal -JournalRoot $script:root } | Should Throw "not owned by and restricted to SYSTEM/Administrators"
            } finally {
                $script:breakJournalFile = $false
            }
        }
    }

    It "refuses a journal root that is a junction (r2: Codex P1)" {
        $link = Join-Path $script:pd "EndpointAgent\msi-rollback"
        New-TestJunction -Link $link -Target (Join-Path $TestDrive ("jt-" + [guid]::NewGuid().ToString("N")))
        { Write-RollbackJournal -JournalRoot $link -SnapshotDocument $script:doc } | Should Throw "PATH_REPARSE (stage directory)"
    }

    It "commit refuses a payload that contains a junction and keeps all evidence (r2: Codex P1)" {
        $outside = Join-Path $TestDrive ("outside-" + [guid]::NewGuid().ToString("N"))
        New-TestJunction -Link (Join-Path $script:snapshot.RollbackRoot "install\link") -Target $outside
        [System.IO.File]::WriteAllText((Join-Path $outside "keep.txt"), "keep")
        Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc | Out-Null
        { Complete-RollbackJournalCommit -JournalRoot $script:root } | Should Throw "PAYLOAD_REPARSE (stage cleanup)"
        Test-Path -LiteralPath (Join-Path $outside "keep.txt") | Should Be $true
        Test-Path -LiteralPath (Get-RollbackJournalPath -JournalRoot $script:root) | Should Be $true
        Test-Path -LiteralPath $script:snapshot.RollbackRoot | Should Be $true
    }

    It "restore refuses a payload that contains a junction before invoking the restore action (r2: Codex P1)" {
        $outside = Join-Path $TestDrive ("outside-" + [guid]::NewGuid().ToString("N"))
        New-TestJunction -Link (Join-Path $script:snapshot.RollbackRoot "install\link") -Target $outside
        Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc | Out-Null
        $script:called = $false
        $thrown = $null
        try { Invoke-RollbackJournalRestore -JournalRoot $script:root -RestoreAction { $script:called = $true; $true } | Out-Null } catch { $thrown = $_.Exception.Message }
        $thrown | Should Match "PAYLOAD_REPARSE \(stage payload-check\)"
        $script:called | Should Be $false
        Test-Path -LiteralPath (Get-RollbackJournalPath -JournalRoot $script:root) | Should Be $true
    }

    It "r3: a module-bound action that writes an error and returns `$true is NOT a success; evidence kept (Codex r2 P2 counterexample)" {
        Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc | Out-Null
        $m = New-Module -ScriptBlock { function Get-ModuleAction { { param($s) Write-Error "module restore step failed"; $true } } }
        $saved = $ErrorActionPreference; $ErrorActionPreference = "Continue"
        $thrown = $null
        try { Invoke-RollbackJournalRestore -JournalRoot $script:root -RestoreAction (& $m { Get-ModuleAction }) | Out-Null } catch { $thrown = $_.Exception.Message } finally { $ErrorActionPreference = $saved }
        $thrown | Should Match "RESTORE_FAILED \(stage restore\)"
        Test-Path -LiteralPath (Get-RollbackJournalPath -JournalRoot $script:root) | Should Be $true
        Test-Path -LiteralPath $script:snapshot.RollbackRoot | Should Be $true
        Test-Path -LiteralPath (Join-Path $script:root "rollback-failed.json") | Should Be $true
    }

    It "r3: an explicit -ErrorAction Continue error followed by `$true is NOT a success" {
        Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc | Out-Null
        $thrown = $null
        try { Invoke-RollbackJournalRestore -JournalRoot $script:root -RestoreAction { param($s) Write-Error "x" -ErrorAction Continue; $true } | Out-Null } catch { $thrown = $_.Exception.Message }
        $thrown | Should Match "RESTORE_FAILED"
        Test-Path -LiteralPath $script:snapshot.RollbackRoot | Should Be $true
    }

    It "r3: a failed restore leaves no raw record in `$Error, only the sanitized failure" {
        Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc | Out-Null
        try { Invoke-RollbackJournalRestore -JournalRoot $script:root -RestoreAction { param($s) throw ("sc failed " + ($s.Environment.Entries -join ";")) } | Out-Null } catch { }
        $text = ($global:Error | Format-List * -Force | Out-String -Width 8192)
        $text | Should Not Match ([regex]::Escape("hmac-SECRET"))
        $text | Should Not Match "gizli"
        $text | Should Not Match "k9z"
        $text | Should Match "MSI runtime rollback FAILED: RESTORE_FAILED"
    }

    It "r3: an unrecognized service name (trailing newline) is not echoed; message has no service name or path" {
        $script:doc.Name = "EndpointAgent`n"
        Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc | Out-Null
        $thrown = $null
        try { Invoke-RollbackJournalRestore -JournalRoot $script:root -RestoreAction { throw "x" } | Out-Null } catch { $thrown = $_.Exception.Message }
        $thrown | Should Not Match "`n"
        $thrown | Should Not Match "EndpointAgent"
        $thrown | Should Not Match ([regex]::Escape($script:pd))
        ([System.IO.File]::ReadAllText((Join-Path $script:root "rollback-failed.json")) | ConvertFrom-Json).service | Should BeExactly "<unrecognized>"
    }

    It "r3: the restore source must be the verified payload's install directory (PAYLOAD_UNBOUND)" {
        $script:doc.RollbackInstallPath = Join-Path $TestDrive "unrelated-source"
        Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc | Out-Null
        $script:called = $false
        $thrown = $null
        try { Invoke-RollbackJournalRestore -JournalRoot $script:root -RestoreAction { $script:called = $true; $true } | Out-Null } catch { $thrown = $_.Exception.Message }
        $thrown | Should Match "PAYLOAD_UNBOUND \(stage payload-check\)"
        $script:called | Should Be $false
    }

    It "r3: a missing payload means the restore never runs (PAYLOAD_MISSING)" {
        Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc | Out-Null
        Remove-Item -LiteralPath $script:snapshot.RollbackRoot -Recurse -Force
        $script:called = $false
        $thrown = $null
        try { Invoke-RollbackJournalRestore -JournalRoot $script:root -RestoreAction { $script:called = $true; $true } | Out-Null } catch { $thrown = $_.Exception.Message }
        $thrown | Should Match "PAYLOAD_MISSING \(stage payload-check\)"
        $script:called | Should Be $false
        Test-Path -LiteralPath (Get-RollbackJournalPath -JournalRoot $script:root) | Should Be $true
    }

    It "r3: the restore target must be the fixed MSI install directory (TARGET_UNTRUSTED)" {
        $script:doc.InstallPath = Join-Path $TestDrive "elsewhere"
        Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc | Out-Null
        $script:called = $false
        $thrown = $null
        try { Invoke-RollbackJournalRestore -JournalRoot $script:root -RestoreAction { $script:called = $true; $true } | Out-Null } catch { $thrown = $_.Exception.Message }
        $thrown | Should Match "TARGET_UNTRUSTED \(stage payload-check\)"
        $script:called | Should Be $false
    }

    It "r3: a junction above the payload (EndpointAgent\rollback) is refused before the restore action" {
        Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc | Out-Null
        $rollbackDir = Join-Path $script:pd "EndpointAgent\rollback"
        $real = Join-Path $TestDrive ("real-rollback-" + [guid]::NewGuid().ToString("N"))
        Move-Item -LiteralPath $rollbackDir -Destination $real
        New-TestJunction -Link $rollbackDir -Target $real
        $script:called = $false
        $thrown = $null
        try { Invoke-RollbackJournalRestore -JournalRoot $script:root -RestoreAction { $script:called = $true; $true } | Out-Null } catch { $thrown = $_.Exception.Message }
        $thrown | Should Match "PATH_REPARSE \(stage payload-check\)"
        $script:called | Should Be $false
        Test-Path -LiteralPath (Get-RollbackJournalPath -JournalRoot $script:root) | Should Be $true
    }

    It "r3: a journal root outside the EndpointAgent anchor is refused" {
        $outside = Join-Path $TestDrive ("outside-root-" + [guid]::NewGuid().ToString("N"))
        { Write-RollbackJournal -JournalRoot $outside -SnapshotDocument $script:doc } | Should Throw "PATH_OUTSIDE_ANCHOR (stage ancestry)"
        Test-Path -LiteralPath $outside | Should Be $false
    }

    It "r3 (M9): an existing journal is refused at the pre-check, before any temp file is created" {
        Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc | Out-Null
        { Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc } | Should Throw "JOURNAL_EXISTS (stage precheck)"
        @(Get-ChildItem -LiteralPath $script:root -Force -Filter "journal.tmp-*").Count | Should Be 0
        Assert-MockCalled New-RollbackJournalFileSecurity -Times 1 -Exactly -Scope It
    }

    It "r3 (N13/N14): the creation descriptor is really applied to the new journal directory and file" {
        Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc | Out-Null
        $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $expected = ((@("S-1-5-18", "S-1-5-32-544", $me)) | Sort-Object -Unique) -join ","
        foreach ($p in @($script:root, (Get-RollbackJournalPath -JournalRoot $script:root))) {
            $state = Get-TestRealAclState -Path $p
            $state.Protected | Should Be $true
            $state.Inherited | Should Be $false
            $state.Sids | Should BeExactly $expected
        }
    }

    It "r3: a reparse point ABOVE the anchor (ProgramData itself) is refused" {
        $realPd = Join-Path $TestDrive ("pd-real-" + [guid]::NewGuid().ToString("N"))
        New-Item -ItemType Directory -Force -Path (Join-Path $realPd "EndpointAgent") | Out-Null
        $linkPd = Join-Path $TestDrive ("pd-link-" + [guid]::NewGuid().ToString("N"))
        New-TestJunction -Link $linkPd -Target $realPd
        $env:ProgramData = $linkPd
        { Write-RollbackJournal -JournalRoot (Get-RollbackJournalDefaultRoot) -SnapshotDocument $script:doc } | Should Throw "PATH_REPARSE (stage ancestry)"
        Test-Path -LiteralPath (Join-Path $realPd "EndpointAgent\msi-rollback") | Should Be $false
    }

    Context "a non-terminating error while cleaning up after a restore" {
        Mock Remove-RollbackJournalArtifacts { Write-Error "cleanup step failed" }
        It "r3: is reported as CLEANUP_FAILED, never as restored" {
            Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc | Out-Null
            $saved = $ErrorActionPreference; $ErrorActionPreference = "Continue"
            $result = $null; $thrown = $null
            try { $result = Invoke-RollbackJournalRestore -JournalRoot $script:root -RestoreAction { param($s) Restore-TestInstallTree $s; $true } } catch { $thrown = $_.Exception.Message } finally { $ErrorActionPreference = $saved }
            $result | Should BeNullOrEmpty
            $thrown | Should Match "CLEANUP_FAILED \(stage cleanup\)"
        }
    }

    Context "no file descriptor" {
        Mock New-RollbackJournalFileSecurity { $null }
        It "r3 (N13): without a file descriptor nothing is written (DESCRIPTOR_MISSING)" {
            { Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc } | Should Throw "DESCRIPTOR_MISSING (stage file)"
            Test-Path -LiteralPath (Get-RollbackJournalPath -JournalRoot $script:root) | Should Be $false
            @(Get-ChildItem -LiteralPath $script:root -Force -Filter "journal.tmp-*").Count | Should Be 0
        }
    }

    Context "no directory descriptor" {
        Mock New-RollbackJournalDirectorySecurity { $null }
        It "r3 (N14): without a directory descriptor no journal directory is created (DESCRIPTOR_MISSING)" {
            { Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc } | Should Throw "DESCRIPTOR_MISSING (stage directory)"
            Test-Path -LiteralPath $script:root | Should Be $false
        }
    }

    Context "a payload entry that is not SYSTEM/Administrators-only" {
        Mock Get-RollbackJournalPathSecurity { New-TestSecurityWithOwner -OwnerSid "S-1-5-32-545" -Leaf } -ParameterFilter { $Path -like "*\install\endpoint-agent.exe" }
        It "r3: is refused before the restore action (PAYLOAD_UNTRUSTED)" {
            Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc | Out-Null
            $script:called = $false
            $thrown = $null
            try { Invoke-RollbackJournalRestore -JournalRoot $script:root -RestoreAction { $script:called = $true; $true } | Out-Null } catch { $thrown = $_.Exception.Message }
            $thrown | Should Match "PAYLOAD_UNTRUSTED \(stage payload-check\)"
            $script:called | Should Be $false
        }
    }

    Context "an intermediate directory (EndpointAgent\rollback) owned by another principal" {
        Mock Get-RollbackJournalPathSecurity { New-TestSecurityWithOwner -OwnerSid "S-1-5-32-545" } -ParameterFilter { $Path -like "*\EndpointAgent\rollback" }
        It "r3: is refused before the restore action (PATH_UNTRUSTED)" {
            Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc | Out-Null
            $script:called = $false
            $thrown = $null
            try { Invoke-RollbackJournalRestore -JournalRoot $script:root -RestoreAction { $script:called = $true; $true } | Out-Null } catch { $thrown = $_.Exception.Message }
            $thrown | Should Match "PATH_UNTRUSTED \(stage payload-check\)"
            $script:called | Should Be $false
        }
    }

    # ------------------------------------------------------------------ r4 ---
    # P1: error codes come only from a fixed allowlist and only from errors the
    # library itself raised; external text is never parsed for a code and no
    # raw record survives in $Error (Codex r3 'internalLooking'/'publicLooking').

    It "r4 (P1): a restore error shaped like an internal code is never trusted as a code; no value in message, marker or `$Error" {
        Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc | Out-Null
        $before = @($global:Error)
        $thrown = $null
        try {
            Invoke-RollbackJournalRestore -JournalRoot $script:root -RestoreAction {
                param($s) throw ("[RJ:TOKENVALUE_SECRET_XYZ] " + ($s.Environment.Entries -join ";"))
            } | Out-Null
        } catch { $thrown = $_.Exception.Message }
        $thrown | Should Match "RESTORE_FAILED \(stage restore\)"
        $markerText = [System.IO.File]::ReadAllText((Join-Path $script:root "rollback-failed.json"))
        ($markerText | ConvertFrom-Json).errorCode | Should BeExactly "RESTORE_FAILED"
        $new = Get-TestNewErrorText -Before $before
        foreach ($leak in @("TOKENVALUE_SECRET_XYZ", "hmac-SECRET", "gizli", "k9z")) {
            $thrown | Should Not Match ([regex]::Escape($leak))
            $markerText | Should Not Match ([regex]::Escape($leak))
            $new.Text | Should Not Match ([regex]::Escape($leak))
        }
        Test-Path -LiteralPath (Get-RollbackJournalPath -JournalRoot $script:root) | Should Be $true
        Test-Path -LiteralPath $script:snapshot.RollbackRoot | Should Be $true
    }

    It "r4 (P1): a non-terminating internal-looking error from the restore action is not trusted either" {
        Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc | Out-Null
        $before = @($global:Error)
        $thrown = $null
        try {
            Invoke-RollbackJournalRestore -JournalRoot $script:root -RestoreAction {
                param($s) Write-Error "[RJ:NONTERM_SECRET_CODE] x" -ErrorAction Continue; Restore-TestInstallTree $s; $true
            } | Out-Null
        } catch { $thrown = $_.Exception.Message }
        $thrown | Should Match "RESTORE_FAILED \(stage restore\)"
        $thrown | Should Not Match "NONTERM_SECRET_CODE"
        (Get-TestNewErrorText -Before $before).Text | Should Not Match "NONTERM_SECRET_CODE"
    }

    It "r4 (P1): a policy factory error shaped like an internal code maps to CONVERT_FAILED without its text" {
        Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc | Out-Null
        $before = @($global:Error)
        $thrown = $null
        try {
            Invoke-RollbackJournalRestore -JournalRoot $script:root `
                -FailurePolicyFactory { param($f) throw "[RJ:FACTORY_SECRET_VALUE] y" } `
                -RestoreAction { param($s) $true } | Out-Null
        } catch { $thrown = $_.Exception.Message }
        $thrown | Should Match "CONVERT_FAILED \(stage convert\)"
        $thrown | Should Not Match "FACTORY_SECRET_VALUE"
        ([System.IO.File]::ReadAllText((Join-Path $script:root "rollback-failed.json")) | ConvertFrom-Json).errorCode | Should BeExactly "CONVERT_FAILED"
        (Get-TestNewErrorText -Before $before).Text | Should Not Match "FACTORY_SECRET_VALUE"
    }

    It "r4 (P1): an error that imitates the public failure prefix is removed from `$Error; only the library's own record remains" {
        Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc | Out-Null
        $before = @($global:Error)
        try {
            Invoke-RollbackJournalRestore -JournalRoot $script:root -RestoreAction {
                param($s) throw ("MSI runtime rollback FAILED: PUBLIC_PREFIX_SECRET_42 " + ($s.Environment.Entries -join ";"))
            } | Out-Null
        } catch { }
        $new = Get-TestNewErrorText -Before $before
        $new.Text | Should Not Match "PUBLIC_PREFIX_SECRET_42"
        $new.Text | Should Not Match ([regex]::Escape("hmac-SECRET"))
        $new.Count | Should Be 1
        $new.Text | Should Match "MSI runtime rollback FAILED: RESTORE_FAILED \(stage restore\)"
    }

    It "r4 (P1): write and commit failures also leave exactly one sanitized record in `$Error" {
        Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc | Out-Null
        $before = @($global:Error)
        try { Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc | Out-Null } catch { }
        $new = Get-TestNewErrorText -Before $before
        $new.Count | Should Be 1
        $new.Text | Should Match "MSI rollback journal write FAILED: JOURNAL_EXISTS \(stage precheck\)"
        $new.Text | Should Not Match ([regex]::Escape($script:pd))

        $outside = Join-Path $TestDrive ("outside-" + [guid]::NewGuid().ToString("N"))
        New-Item -ItemType Directory -Force -Path $outside | Out-Null
        $root2 = Join-Path $script:pd ("EndpointAgent\msi-rollback-" + [guid]::NewGuid().ToString("N"))
        $script:doc.RollbackRoot = $outside
        Write-RollbackJournal -JournalRoot $root2 -SnapshotDocument $script:doc | Out-Null
        $before = @($global:Error)
        try { Complete-RollbackJournalCommit -JournalRoot $root2 | Out-Null } catch { }
        $new = Get-TestNewErrorText -Before $before
        $new.Count | Should Be 1
        $new.Text | Should Match "MSI rollback journal commit FAILED: PAYLOAD_OUTSIDE \(stage cleanup\)"
        $new.Text | Should Not Match ([regex]::Escape($outside))
    }

    It "r4 (P1): only errors the library raised, with an allowlisted code, yield that code" {
        $plain = New-Object System.Management.Automation.ErrorRecord(
            (New-Object System.InvalidOperationException("[RJ:JOURNAL_EXISTS] forged")), "x", "NotSpecified", $null)
        Get-RollbackJournalErrorCode -ErrorRecord $plain -Stage "precheck" | Should BeExactly "UNEXPECTED"
        $issued = New-Object System.Management.Automation.ErrorRecord(
            (New-RollbackJournalFailure -Code "JOURNAL_EXISTS" -Detail "d"), "x", "NotSpecified", $null)
        Get-RollbackJournalErrorCode -ErrorRecord $issued -Stage "precheck" | Should BeExactly "JOURNAL_EXISTS"
        # An issued error raised during an external stage still maps by stage.
        Get-RollbackJournalErrorCode -ErrorRecord $issued -Stage "restore" | Should BeExactly "RESTORE_FAILED"
        # A code outside the allowlist cannot be issued.
        $bad = New-RollbackJournalFailure -Code "SECRET_NOT_LISTED" -Detail "d"
        $badRecord = New-Object System.Management.Automation.ErrorRecord($bad, "x", "NotSpecified", $null)
        Get-RollbackJournalErrorCode -ErrorRecord $badRecord -Stage "precheck" | Should BeExactly "UNEXPECTED"
    }

    It "r4 (P1): each allowlist layer holds on its own (issue time and read time)" {
        # Issue time: an unlisted code is never written into the exception.
        (New-RollbackJournalFailure -Code "SECRET_NOT_LISTED" -Detail "d").Message | Should Match "^\[RJ:UNEXPECTED\] "
        # Read time: even an issued exception carrying an unlisted code yields UNEXPECTED.
        $forged = New-Object System.InvalidOperationException("[RJ:NOT_LISTED_VALUE] d")
        [void]$script:RollbackJournalIssuedErrors.Add($forged)
        $record = New-Object System.Management.Automation.ErrorRecord($forged, "x", "NotSpecified", $null)
        Get-RollbackJournalErrorCode -ErrorRecord $record -Stage "precheck" | Should BeExactly "UNEXPECTED"
    }

    It "r4 (P1): the tr-TR culture fix is kept - JOURNAL_EXISTS survives under tr-TR and en-US" {
        foreach ($culture in @("tr-TR", "en-US")) {
            $saved = [System.Threading.Thread]::CurrentThread.CurrentCulture
            try {
                [System.Threading.Thread]::CurrentThread.CurrentCulture = New-Object System.Globalization.CultureInfo($culture)
                $root = Join-Path $script:pd ("EndpointAgent\msi-rollback-" + $culture + "-" + [guid]::NewGuid().ToString("N"))
                Write-RollbackJournal -JournalRoot $root -SnapshotDocument $script:doc | Out-Null
                { Write-RollbackJournal -JournalRoot $root -SnapshotDocument $script:doc } | Should Throw "JOURNAL_EXISTS (stage precheck)"
            } finally {
                [System.Threading.Thread]::CurrentThread.CurrentCulture = $saved
            }
        }
    }

    # P2: '$true' is necessary but not sufficient. Before anything is deleted
    # the library verifies the restored install tree itself (same files, same
    # SHA-256 as the verified payload, binary hash = journaled BinarySha256).
    # Errors suppressed inside the action (SilentlyContinue, Ignore, unchecked
    # native exit codes) therefore cannot turn an unrestored target into
    # 'restored' (Codex r3 'silent'/'naturalFail').

    It "r4 (P2): SilentlyContinue read failure + `$true without a real restore keeps journal and payload (RESTORE_UNVERIFIED)" {
        Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc | Out-Null
        $thrown = $null; $result = $null
        try {
            $result = Invoke-RollbackJournalRestore -JournalRoot $script:root -RestoreAction {
                param($s)
                $null = Get-Content -LiteralPath (Join-Path $s.RollbackInstallPath "missing.bin") -ErrorAction SilentlyContinue
                $true
            }
        } catch { $thrown = $_.Exception.Message }
        $result | Should BeNullOrEmpty
        $thrown | Should Match "RESTORE_UNVERIFIED \(stage verify\)"
        Test-Path -LiteralPath (Get-RollbackJournalPath -JournalRoot $script:root) | Should Be $true
        Test-Path -LiteralPath $script:snapshot.RollbackRoot | Should Be $true
        ([System.IO.File]::ReadAllText((Join-Path $script:root "rollback-failed.json")) | ConvertFrom-Json).errorCode | Should BeExactly "RESTORE_UNVERIFIED"
    }

    It "r4 (P2): Write-Error -ErrorAction SilentlyContinue + `$true without a real restore keeps all evidence" {
        Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc | Out-Null
        $thrown = $null
        try { Invoke-RollbackJournalRestore -JournalRoot $script:root -RestoreAction { param($s) Write-Error "copy failed" -ErrorAction SilentlyContinue; $true } | Out-Null } catch { $thrown = $_.Exception.Message }
        $thrown | Should Match "RESTORE_UNVERIFIED"
        Test-Path -LiteralPath (Get-RollbackJournalPath -JournalRoot $script:root) | Should Be $true
        Test-Path -LiteralPath $script:snapshot.RollbackRoot | Should Be $true
    }

    It "r4 (P2): -ErrorAction Ignore (no `$Error record at all) + `$true without a real restore keeps all evidence" {
        Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc | Out-Null
        $thrown = $null
        try {
            Invoke-RollbackJournalRestore -JournalRoot $script:root -RestoreAction {
                param($s) Copy-Item -LiteralPath (Join-Path $s.RollbackInstallPath "missing.bin") -Destination $s.InstallPath -ErrorAction Ignore; $true
            } | Out-Null
        } catch { $thrown = $_.Exception.Message }
        $thrown | Should Match "RESTORE_UNVERIFIED"
        Test-Path -LiteralPath $script:snapshot.RollbackRoot | Should Be $true
    }

    It "r4 (P2): an unchecked native exit code + `$true without a real restore keeps all evidence" {
        Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc | Out-Null
        $thrown = $null
        try { Invoke-RollbackJournalRestore -JournalRoot $script:root -RestoreAction { param($s) cmd.exe /c exit 7 | Out-Null; $true } | Out-Null } catch { $thrown = $_.Exception.Message }
        $thrown | Should Match "RESTORE_UNVERIFIED"
        Test-Path -LiteralPath $script:snapshot.RollbackRoot | Should Be $true
    }

    It "r4 (P2): a restored tree whose binary differs from the payload is not a success" {
        Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc | Out-Null
        $thrown = $null
        try {
            Invoke-RollbackJournalRestore -JournalRoot $script:root -RestoreAction {
                param($s) Restore-TestInstallTree $s; [System.IO.File]::WriteAllText((Join-Path $s.InstallPath "endpoint-agent.exe"), "tampered"); $true
            } | Out-Null
        } catch { $thrown = $_.Exception.Message }
        $thrown | Should Match "RESTORE_UNVERIFIED"
        Test-Path -LiteralPath $script:snapshot.RollbackRoot | Should Be $true
    }

    It "r4 (P2): a leftover file of the new runtime in the target is not a success" {
        Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc | Out-Null
        $thrown = $null
        try {
            Invoke-RollbackJournalRestore -JournalRoot $script:root -RestoreAction {
                param($s) Restore-TestInstallTree $s; [System.IO.File]::WriteAllText((Join-Path $s.InstallPath "new-only.dll"), "x"); $true
            } | Out-Null
        } catch { $thrown = $_.Exception.Message }
        $thrown | Should Match "RESTORE_UNVERIFIED"
        Test-Path -LiteralPath $script:snapshot.RollbackRoot | Should Be $true
    }

    It "r4 (P2): a restored tree where a non-binary file has different content is not a success" {
        New-Item -ItemType Directory -Force -Path (Join-Path $script:snapshot.RollbackRoot "install\sub") | Out-Null
        [System.IO.File]::WriteAllText((Join-Path $script:snapshot.RollbackRoot "install\sub\policy.json"), '{"a":1}')
        Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc | Out-Null
        $thrown = $null
        try {
            Invoke-RollbackJournalRestore -JournalRoot $script:root -RestoreAction {
                param($s) Restore-TestInstallTree $s; [System.IO.File]::WriteAllText((Join-Path $s.InstallPath "sub\policy.json"), '{"a":2}'); $true
            } | Out-Null
        } catch { $thrown = $_.Exception.Message }
        $thrown | Should Match "RESTORE_UNVERIFIED"
        Test-Path -LiteralPath $script:snapshot.RollbackRoot | Should Be $true
    }

    It "r4 (P2): a target replaced by a junction during the restore is not a success" {
        Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc | Out-Null
        $script:elsewhere = Join-Path $TestDrive ("elsewhere-" + [guid]::NewGuid().ToString("N"))
        $thrown = $null
        try {
            Invoke-RollbackJournalRestore -JournalRoot $script:root -RestoreAction {
                param($s)
                Remove-Item -LiteralPath $s.InstallPath -Recurse -Force
                New-TestJunction -Link $s.InstallPath -Target $script:elsewhere
                Get-ChildItem -LiteralPath $s.RollbackInstallPath -Force | Copy-Item -Destination $script:elsewhere -Recurse -Force
                $true
            } | Out-Null
        } catch { $thrown = $_.Exception.Message }
        $thrown | Should Match "RESTORE_UNVERIFIED"
        Test-Path -LiteralPath $script:snapshot.RollbackRoot | Should Be $true
    }

    It "r4 (P2): a payload binary swapped during the restore (target equals the swapped payload) is not a success" {
        Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc | Out-Null
        $thrown = $null
        try {
            Invoke-RollbackJournalRestore -JournalRoot $script:root -RestoreAction {
                param($s)
                [System.IO.File]::WriteAllText((Join-Path $s.RollbackInstallPath "endpoint-agent.exe"), "swapped")
                Restore-TestInstallTree $s
                $true
            } | Out-Null
        } catch { $thrown = $_.Exception.Message }
        $thrown | Should Match "RESTORE_UNVERIFIED"
        Test-Path -LiteralPath (Get-RollbackJournalPath -JournalRoot $script:root) | Should Be $true
    }

    It "r4 (P2): a junction inside the restored tree is not a success, even if its contents match" {
        New-Item -ItemType Directory -Force -Path (Join-Path $script:snapshot.RollbackRoot "install\sub") | Out-Null
        [System.IO.File]::WriteAllText((Join-Path $script:snapshot.RollbackRoot "install\sub\policy.json"), "{}")
        Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc | Out-Null
        $script:elsewhere = Join-Path $TestDrive ("elsewhere-" + [guid]::NewGuid().ToString("N"))
        $thrown = $null
        try {
            Invoke-RollbackJournalRestore -JournalRoot $script:root -RestoreAction {
                param($s)
                Restore-TestInstallTree $s
                $sub = Join-Path $s.InstallPath "sub"
                Remove-Item -LiteralPath $sub -Recurse -Force
                New-TestJunction -Link $sub -Target $script:elsewhere
                [System.IO.File]::WriteAllText((Join-Path $script:elsewhere "policy.json"), "{}")
                $true
            } | Out-Null
        } catch { $thrown = $_.Exception.Message }
        $thrown | Should Match "RESTORE_UNVERIFIED"
        Test-Path -LiteralPath $script:snapshot.RollbackRoot | Should Be $true
    }

    It "r4 (P2): an ancestor of the target that becomes a junction during the restore is not a success" {
        Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc | Out-Null
        $script:realPf = Join-Path $TestDrive ("pf-real-" + [guid]::NewGuid().ToString("N"))
        $thrown = $null
        try {
            Invoke-RollbackJournalRestore -JournalRoot $script:root -RestoreAction {
                param($s)
                $pf = Split-Path -Parent $s.InstallPath
                Move-Item -LiteralPath $pf -Destination $script:realPf
                New-TestJunction -Link $pf -Target $script:realPf
                # .NET in place, not New-Item/Copy-Item: PS 5.1 New-Item -Force
                # below a junction may not create the directory (Copy-Item then
                # makes a FILE named like it). The restore must be real so that
                # only the ancestor check can reject it; the target holds only
                # the binary, so overwriting it restores the payload tree.
                [System.IO.File]::Copy((Join-Path $s.RollbackInstallPath "endpoint-agent.exe"), (Join-Path $s.InstallPath "endpoint-agent.exe"), $true)
                if ([System.IO.File]::ReadAllText((Join-Path $s.InstallPath "endpoint-agent.exe")) -cne "old-binary") { throw "test setup: restore did not happen" }
                $true
            } | Out-Null
        } catch { $thrown = $_.Exception.Message }
        $thrown | Should Match "RESTORE_UNVERIFIED"
        Test-Path -LiteralPath $script:snapshot.RollbackRoot | Should Be $true
    }

    It "r4 (P2): a payload whose binary does not match the journaled BinarySha256 is refused before the action (PAYLOAD_MISMATCH)" {
        [System.IO.File]::WriteAllText((Join-Path $script:snapshot.RollbackRoot "install\endpoint-agent.exe"), "swapped")
        Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc | Out-Null
        $script:called = $false
        $thrown = $null
        try { Invoke-RollbackJournalRestore -JournalRoot $script:root -RestoreAction { $script:called = $true; $true } | Out-Null } catch { $thrown = $_.Exception.Message }
        $thrown | Should Match "PAYLOAD_MISMATCH \(stage payload-check\)"
        $script:called | Should Be $false
        Test-Path -LiteralPath (Get-RollbackJournalPath -JournalRoot $script:root) | Should Be $true
    }

    It "r4 (P2): handled absence queries (as in the real restore) do not turn a verified restore into a failure; their records are purged" {
        Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc | Out-Null
        $before = @($global:Error)
        $result = Invoke-RollbackJournalRestore -JournalRoot $script:root -RestoreAction {
            param($s)
            # install.ps1 Wait-ForServiceAbsent / Test-ServiceExists pattern.
            $null = Get-Service -Name ("EA-absent-" + [guid]::NewGuid().ToString("N")) -ErrorAction SilentlyContinue
            Restore-TestInstallTree $s
            $true
        }
        $result | Should Be "restored"
        Test-Path -LiteralPath (Get-RollbackJournalPath -JournalRoot $script:root) | Should Be $false
        Test-Path -LiteralPath $script:snapshot.RollbackRoot | Should Be $false
        (Get-TestNewErrorText -Before $before).Count | Should Be 0
        Get-Content -LiteralPath (Join-Path $script:target "endpoint-agent.exe") -Raw | Should BeExactly "old-binary"
    }

    # r5 (Codex r4 P2-3a): the expected tree is fixed in memory at payload-check,
    # before the action runs; the action cannot change the reference. After the
    # action the target AND the payload must both still equal that reference.

    It "r5 (P2-3a): a payload file changed during the restore (same length) and copied to the target is not a success; evidence kept" {
        $cfg = Join-Path $script:snapshot.RollbackRoot "install\config.ini"
        [System.IO.File]::WriteAllText($cfg, "aaaaa")
        Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc | Out-Null
        $journalSha = Get-RollbackJournalFileSha256 -Path (Get-RollbackJournalPath -JournalRoot $script:root)
        $thrown = $null; $result = $null
        try {
            $result = Invoke-RollbackJournalRestore -JournalRoot $script:root -RestoreAction {
                param($s)
                [System.IO.File]::WriteAllText((Join-Path $s.RollbackInstallPath "config.ini"), "bbbbb")
                Restore-TestInstallTree $s
                $true
            }
        } catch { $thrown = $_.Exception.Message }
        $result | Should BeNullOrEmpty
        $thrown | Should Match "RESTORE_UNVERIFIED \(stage verify\)"
        Get-RollbackJournalFileSha256 -Path (Get-RollbackJournalPath -JournalRoot $script:root) | Should BeExactly $journalSha
        Test-Path -LiteralPath $script:snapshot.RollbackRoot | Should Be $true
        ([System.IO.File]::ReadAllText((Join-Path $script:root "rollback-failed.json")) | ConvertFrom-Json).errorCode | Should BeExactly "RESTORE_UNVERIFIED"
    }

    It "r5 (P2-3a): a payload file removed from both sides during the restore is not a success; evidence kept" {
        [System.IO.File]::WriteAllText((Join-Path $script:snapshot.RollbackRoot "install\config.ini"), "aaaaa")
        Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc | Out-Null
        $thrown = $null
        try {
            Invoke-RollbackJournalRestore -JournalRoot $script:root -RestoreAction {
                param($s)
                Remove-Item -LiteralPath (Join-Path $s.RollbackInstallPath "config.ini") -Force
                Restore-TestInstallTree $s
                $true
            } | Out-Null
        } catch { $thrown = $_.Exception.Message }
        $thrown | Should Match "RESTORE_UNVERIFIED \(stage verify\)"
        Test-Path -LiteralPath (Get-RollbackJournalPath -JournalRoot $script:root) | Should Be $true
        Test-Path -LiteralPath (Join-Path $script:snapshot.RollbackRoot "install") | Should Be $true
    }

    It "r5 (P2-3a): a correct target with a payload changed after the copy keeps the evidence (source must still equal the reference)" {
        [System.IO.File]::WriteAllText((Join-Path $script:snapshot.RollbackRoot "install\config.ini"), "aaaaa")
        Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc | Out-Null
        $thrown = $null
        try {
            Invoke-RollbackJournalRestore -JournalRoot $script:root -RestoreAction {
                param($s)
                Restore-TestInstallTree $s
                [System.IO.File]::WriteAllText((Join-Path $s.RollbackInstallPath "config.ini"), "bbbbb")
                $true
            } | Out-Null
        } catch { $thrown = $_.Exception.Message }
        $thrown | Should Match "RESTORE_UNVERIFIED \(stage verify\)"
        Test-Path -LiteralPath (Get-RollbackJournalPath -JournalRoot $script:root) | Should Be $true
        Test-Path -LiteralPath $script:snapshot.RollbackRoot | Should Be $true
        Get-Content -LiteralPath (Join-Path $script:target "config.ini") -Raw | Should BeExactly "aaaaa"
    }

    It "r5 (P2-3a): a payload binary that changes between its hash check and the reference read is caught by the final binary check" {
        # The pre-action reference covers the binary only through its own read.
        # Model a swap in that window: the first hash call (the payload-check of
        # endpoint-agent.exe) reports the journaled hash and then the content
        # changes; every later call hashes the real content.
        Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc | Out-Null
        $script:journaledSha = ([string]$script:doc.BinarySha256).ToLowerInvariant()
        $script:shaCalls = 0
        Mock Get-RollbackJournalFileSha256 {
            param($Path)
            $script:shaCalls++
            if ($script:shaCalls -eq 1) {
                [System.IO.File]::WriteAllText($Path, "swapped-in-window")
                return $script:journaledSha
            }
            $sha = [System.Security.Cryptography.SHA256]::Create()
            try {
                return ((@($sha.ComputeHash([System.IO.File]::ReadAllBytes($Path))) | ForEach-Object { $_.ToString("x2", [System.Globalization.CultureInfo]::InvariantCulture) }) -join "")
            } finally { $sha.Dispose() }
        }
        $thrown = $null
        try {
            Invoke-RollbackJournalRestore -JournalRoot $script:root -RestoreAction { param($s) Restore-TestInstallTree $s; $true } | Out-Null
        } catch { $thrown = $_.Exception.Message }
        $script:shaCalls | Should BeGreaterThan 1
        $thrown | Should Match "RESTORE_UNVERIFIED \(stage verify\)"
        Test-Path -LiteralPath (Get-RollbackJournalPath -JournalRoot $script:root) | Should Be $true
        Test-Path -LiteralPath $script:snapshot.RollbackRoot | Should Be $true
    }

    # r5 (Codex r4 P2-3b): relative names are compared code unit by code unit
    # (ordinal, no case folding, no normalization). Two names are equal only if
    # they are the same string; anything else is a different file.

    It "r5 (P2-3b): names that differ only by Unicode normalization are different files under tr-TR and en-US" {
        $composed = "caf" + [char]0x00E9 + ".txt"
        $decomposed = "cafe" + [char]0x0301 + ".txt"
        [System.IO.File]::WriteAllText((Join-Path $script:snapshot.RollbackRoot ("install\" + $composed)), "same")
        Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc | Out-Null
        foreach ($culture in @("tr-TR", "en-US")) {
            $saved = [System.Threading.Thread]::CurrentThread.CurrentCulture
            try {
                [System.Threading.Thread]::CurrentThread.CurrentCulture = New-Object System.Globalization.CultureInfo($culture)
                ($composed -ceq $decomposed) | Should Be $true    # the culture-aware equality r4 relied on
                $script:pair = @($composed, $decomposed)
                $thrown = $null
                try {
                    Invoke-RollbackJournalRestore -JournalRoot $script:root -RestoreAction {
                        param($s)
                        Restore-TestInstallTree $s
                        Rename-Item -LiteralPath (Join-Path $s.InstallPath $script:pair[0]) -NewName $script:pair[1]
                        $true
                    } | Out-Null
                } catch { $thrown = $_.Exception.Message }
                $thrown | Should Match "RESTORE_UNVERIFIED \(stage verify\)"
                Test-Path -LiteralPath (Get-RollbackJournalPath -JournalRoot $script:root) | Should Be $true
                Test-Path -LiteralPath (Join-Path $script:snapshot.RollbackRoot ("install\" + $composed)) | Should Be $true
                Test-Path -LiteralPath (Join-Path $script:target $composed) | Should Be $false
            } finally {
                [System.Threading.Thread]::CurrentThread.CurrentCulture = $saved
            }
        }
    }

    It "r5 (P2-3b): a dotless-i name is not the same file as its dotted twin under tr-TR and en-US" {
        $dotless = "f" + [char]0x0131 + "le.txt"
        [System.IO.File]::WriteAllText((Join-Path $script:snapshot.RollbackRoot ("install\" + $dotless)), "same")
        Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc | Out-Null
        foreach ($culture in @("tr-TR", "en-US")) {
            $saved = [System.Threading.Thread]::CurrentThread.CurrentCulture
            try {
                [System.Threading.Thread]::CurrentThread.CurrentCulture = New-Object System.Globalization.CultureInfo($culture)
                $script:pair = @($dotless, "file.txt")
                $thrown = $null
                try {
                    Invoke-RollbackJournalRestore -JournalRoot $script:root -RestoreAction {
                        param($s)
                        Restore-TestInstallTree $s
                        Rename-Item -LiteralPath (Join-Path $s.InstallPath $script:pair[0]) -NewName $script:pair[1]
                        $true
                    } | Out-Null
                } catch { $thrown = $_.Exception.Message }
                $thrown | Should Match "RESTORE_UNVERIFIED \(stage verify\)"
                Test-Path -LiteralPath (Get-RollbackJournalPath -JournalRoot $script:root) | Should Be $true
            } finally {
                [System.Threading.Thread]::CurrentThread.CurrentCulture = $saved
            }
        }
    }

    It "r5 (P2-3b): a case-only rename in the target is not taken as identical (fail closed; the real restore copies names verbatim)" {
        [System.IO.File]::WriteAllText((Join-Path $script:snapshot.RollbackRoot "install\Config.ini"), "same")
        Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc | Out-Null
        $thrown = $null
        try {
            Invoke-RollbackJournalRestore -JournalRoot $script:root -RestoreAction {
                param($s)
                Restore-TestInstallTree $s
                Rename-Item -LiteralPath (Join-Path $s.InstallPath "Config.ini") -NewName "config.ini"
                $true
            } | Out-Null
        } catch { $thrown = $_.Exception.Message }
        $thrown | Should Match "RESTORE_UNVERIFIED \(stage verify\)"
        Test-Path -LiteralPath $script:snapshot.RollbackRoot | Should Be $true
    }

    It "r5: a verified restore of a tree with non-ASCII names still succeeds (no false failure)" {
        $composed = "caf" + [char]0x00E9 + ".txt"
        $dotless = "f" + [char]0x0131 + "le.txt"
        New-Item -ItemType Directory -Force -Path (Join-Path $script:snapshot.RollbackRoot "install\Alt") | Out-Null
        [System.IO.File]::WriteAllText((Join-Path $script:snapshot.RollbackRoot ("install\" + $composed)), "c")
        [System.IO.File]::WriteAllText((Join-Path $script:snapshot.RollbackRoot ("install\Alt\" + $dotless)), "d")
        Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc | Out-Null
        $saved = [System.Threading.Thread]::CurrentThread.CurrentCulture
        try {
            [System.Threading.Thread]::CurrentThread.CurrentCulture = New-Object System.Globalization.CultureInfo("tr-TR")
            Invoke-RollbackJournalRestore -JournalRoot $script:root -RestoreAction { param($s) Restore-TestInstallTree $s; $true } | Should Be "restored"
        } finally {
            [System.Threading.Thread]::CurrentThread.CurrentCulture = $saved
        }
        Test-Path -LiteralPath (Get-RollbackJournalPath -JournalRoot $script:root) | Should Be $false
        Get-Content -LiteralPath (Join-Path $script:target ("Alt\" + $dotless)) -Raw | Should BeExactly "d"
    }

    It "r5 (S5): a failing restore keeps all 255 earlier `$Error records when `$Error is one short of full; exactly one new sanitized record" {
        Write-RollbackJournal -JournalRoot $script:root -SnapshotDocument $script:doc | Out-Null
        $savedMax = $global:MaximumErrorCount
        try {
            $global:MaximumErrorCount = 256
            $global:Error.Clear()
            for ($i = 0; $i -lt 255; $i++) { Write-Error ("prior-record-" + $i) -ErrorAction SilentlyContinue }
            $prior = @($global:Error)
            $prior.Count | Should Be 255
            try { Invoke-RollbackJournalRestore -JournalRoot $script:root -RestoreAction { param($s) throw "restore step failed" } | Out-Null } catch { }
            $now = New-Object 'System.Collections.Generic.HashSet[object]'
            foreach ($r in @($global:Error)) { [void]$now.Add($r) }
            @($prior | Where-Object { $now.Contains($_) }).Count | Should Be 255
            @($global:Error | Where-Object { $_.Exception.Message -like "MSI runtime rollback FAILED: RESTORE_FAILED (stage restore)*" }).Count | Should Be 1
            $global:Error.Count | Should Be 256
        } finally {
            $global:MaximumErrorCount = $savedMax
        }
    }

    It "no journal means nothing to roll back and the restore action is not invoked" {
        $script:called = $false
        Invoke-RollbackJournalRestore -JournalRoot $script:root -RestoreAction { $script:called = $true } | Should Be "no-journal"
        $script:called | Should Be $false
    }
}

Describe "Rollback journal stream boundary in a separate process (#266 A3, r3)" {
    It "no warning/host/information/verbose/debug/error record or `$Error entry from the restore action or the policy factory leaves the call; module error + `$true is not a success" {
        $child = Join-Path $PSScriptRoot "rollback-journal.TestChild.ps1"
        $lib = Join-Path $PSScriptRoot "rollback-journal.ps1"
        $out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $child -Lib $lib -Work (Join-Path $TestDrive "child") 2>&1 | Out-String
        $out | Should Match "CHILD-DONE"
        $out | Should Match "RESULT:LeakyThrow:CAUGHT MSI runtime rollback FAILED: RESTORE_FAILED \(stage restore\)"
        $out | Should Match "JOURNAL:LeakyThrow:True"
        $out | Should Match "RESULT:LeakySuccess:restored"
        $out | Should Match "JOURNAL:LeakySuccess:False"
        $out | Should Match "RESULT:ModuleErrorTrue:CAUGHT MSI runtime rollback FAILED: RESTORE_FAILED \(stage restore\)"
        $out | Should Match "JOURNAL:ModuleErrorTrue:True"
        # r4: internal-looking and public-prefix errors, and a silent error
        # without a real restore.
        $out | Should Match "RESULT:TaggedThrow:CAUGHT MSI runtime rollback FAILED: RESTORE_FAILED \(stage restore\)"
        $out | Should Match "JOURNAL:TaggedThrow:True"
        $out | Should Match "RESULT:PublicPrefix:CAUGHT MSI runtime rollback FAILED: RESTORE_FAILED \(stage restore\)"
        $out | Should Match "JOURNAL:PublicPrefix:True"
        $out | Should Match "RESULT:SilentNoRestore:CAUGHT MSI runtime rollback FAILED: RESTORE_UNVERIFIED \(stage verify\)"
        $out | Should Match "JOURNAL:SilentNoRestore:True"
        $out | Should Not Match "STREAM-SECRET"
        $out | Should Not Match "STREAM_SECRET_TAG"
        $LASTEXITCODE | Should Be 0
    }
}
