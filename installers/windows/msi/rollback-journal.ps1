<#
.SYNOPSIS
  MSI runtime rollback journal (platform-agent#266): encrypted, ACL-protected
  persistence of the prior-runtime snapshot across deferred custom-action
  processes.

.DESCRIPTION
  install.ps1 already snapshots the existing service (binary/install tree,
  tree ACLs, service SDDL, failure-action policy, start mode, service-specific
  Environment) and restores it IN-PROCESS when its own replacement fails. Once
  the install custom action has returned, that snapshot is gone, so a failure
  later in the MSI transaction (before InstallFinalize) cannot restore the old
  runtime. This file provides the persistence layer a rollback / commit custom
  action needs:

    - ConvertTo-RollbackJournalSnapshotDocument / ConvertFrom-...: lossless,
      serializable form of install.ps1's New-ServiceReplacementSnapshot object
      (ACLs as SDDL, failure policy as plain fields);
    - Write-RollbackJournal / Read-RollbackJournal: the whole snapshot,
      including the raw service Environment, is stored ONLY inside a DPAPI
      LocalMachine blob (machine-bound; with an application entropy). The
      journal directory and every file are created with their protected
      descriptor in place (owner BUILTIN\Administrators; DACL SYSTEM +
      Administrators only); without a descriptor nothing is created. Paths
      must lie below ProgramData\EndpointAgent with no reparse point in the
      ancestor chain and SYSTEM/Administrators-only ownership and ACEs from the
      anchor down; each directory and file is checked again at use. A
      pre-existing directory is never taken over, only verified (fail closed);
    - Complete-RollbackJournalCommit: commit custom-action body; removes the
      journal and the protected rollback payload;
    - Invoke-RollbackJournalRestore: rollback custom-action body. The payload
      is verified entry by entry, the restore source is bound to
      <payload>\install and the restore target to ProgramFiles\EndpointAgent;
      the payload binary must match the journaled BinarySha256. Conversion and
      restore run with every PowerShell stream captured and dropped. Success
      needs no exception, no captured ErrorRecord from any session state,
      exactly one $true AND (r4) a library-side verification of the result:
      the restore target holds exactly the payload's install tree (same
      directories, files, lengths and SHA-256, no reparse point) and its binary
      has the journaled hash. (r5) The expected tree is read once, before the
      action runs, and kept in memory; after the action both the target and
      the payload must equal it, names compared ordinally (no case folding or
      Unicode normalization). Only then are journal + payload removed. Errors
      the action suppresses (SilentlyContinue, Ignore, unchecked native exit
      codes) cannot make an unrestored tree pass. Service metadata (SDDL,
      Environment, failure policy, start mode) is not observable here and stays
      the action's own assertion (install.ps1 Restore-ServiceReplacementSnapshot).

  Error boundary: Write-RollbackJournal, Complete-RollbackJournalCommit and
  Invoke-RollbackJournalRestore surface failures only as a fixed message with
  an allowlisted code and a fixed stage name (no exception text, paths, service
  names or journaled values). A code is taken only from an error the library
  raised itself (New-RollbackJournalFailure, by object identity) and never
  from text: errors of the caller-supplied policy factory and restore action
  map by stage (CONVERT_FAILED / RESTORE_FAILED). Every $Error record added
  during the call is removed before the single sanitized failure is raised.
  The failure marker carries the same code and stage plus validated short
  references. Direct host writes (Out-Host, [Console]) bypass PowerShell
  streams and are an integration item.

  Not covered here (see the CM-053 design note): the WiX rollback/commit
  custom-action wiring, install.ps1 retaining its snapshot until commit, the
  CI fault-injection custom action, and the structured ConfigData transport
  (which waits on the CustomActionData architecture decision).

  Dot-source only; this file performs no action when loaded.
#>

Add-Type -AssemblyName System.Security

$script:RollbackJournalFormat = "endpoint-agent-msi-rollback-journal"
$script:RollbackJournalVersion = 1
$script:RollbackJournalProtection = "DPAPI-LocalMachine"
$script:RollbackJournalEntropy = [System.Text.Encoding]::UTF8.GetBytes("EndpointAgent/MsiRollbackJournal/v1")
$script:RollbackJournalFileName = "journal.json"
$script:RollbackJournalFailureFileName = "rollback-failed.json"
$script:RollbackJournalSystemSid = "S-1-5-18"
$script:RollbackJournalAdminsSid = "S-1-5-32-544"
$script:RollbackJournalServiceNamePattern = '\A[A-Za-z0-9_.-]{1,80}\z'
$script:RollbackJournalPayloadLeafPattern = '\A[A-Za-z0-9_.-]{1,160}\z'
# r4: the only codes that may ever leave the library (message, marker). A code
# is taken only from an error the library itself raised (identity, not text).
$script:RollbackJournalErrorCodes = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
foreach ($code in @(
        'ANCHOR_MISSING', 'CLEANUP_FAILED', 'CONVERT_FAILED', 'DESCRIPTOR_MISSING', 'DIR_EXISTS', 'FILE_EXISTS',
        'JOURNAL_EXISTS', 'JOURNAL_MALFORMED', 'JOURNAL_MISSING', 'JOURNAL_TAMPERED', 'JOURNAL_UNSUPPORTED',
        'PATH_MISSING', 'PATH_OUTSIDE_ANCHOR', 'PATH_REPARSE', 'PATH_UNTRUSTED',
        'PAYLOAD_MISMATCH', 'PAYLOAD_MISSING', 'PAYLOAD_OUTSIDE', 'PAYLOAD_REPARSE', 'PAYLOAD_UNBOUND', 'PAYLOAD_UNTRUSTED',
        'RESTORE_FAILED', 'RESTORE_UNCONFIRMED', 'RESTORE_UNVERIFIED', 'TARGET_REPARSE', 'TARGET_UNTRUSTED', 'UNEXPECTED')) {
    [void]$script:RollbackJournalErrorCodes.Add($code)
}
# Exceptions raised by New-RollbackJournalFailure (reference identity).
$script:RollbackJournalIssuedErrors = New-Object 'System.Collections.Generic.HashSet[object]'
# Stages whose code is fixed by the stage: they run caller-supplied code
# (policy factory, restore action), so nothing they raise is ever parsed.
$script:RollbackJournalExternalStages = @{ 'convert' = 'CONVERT_FAILED'; 'restore' = 'RESTORE_FAILED' }

function Get-RollbackJournalDefaultRoot {
    return (Join-Path $env:ProgramData "EndpointAgent\msi-rollback")
}

function Get-RollbackJournalPayloadParent {
    # install.ps1 New-ServiceReplacementSnapshot creates every rollback payload
    # under this directory; a journal may only point inside it.
    return (Join-Path $env:ProgramData "EndpointAgent\rollback")
}

function Get-RollbackJournalAnchor {
    # install.ps1 hardens this directory (Protect-AgentDirectories); every
    # journal and rollback payload must live below it.
    return (Join-Path $env:ProgramData "EndpointAgent")
}

function Get-RollbackJournalRestoreTarget {
    # The MSI wrapper always installs to this directory (run-agent-install.ps1
    # passes InstallDir = ProgramFiles\EndpointAgent); a journal may only
    # restore into it.
    return (Join-Path $env:ProgramFiles "EndpointAgent")
}

# ------------------------------------------------------- error boundary ---

function New-RollbackJournalFailure {
    # The only way the library raises an internal error. The returned exception
    # is remembered by reference; Get-RollbackJournalErrorCode accepts a code
    # only from such an exception and only if the code is allowlisted. The
    # detail text stays inside the exception and is never surfaced.
    param([Parameter(Mandatory)] [string]$Code, [string]$Detail = "")
    if (-not $script:RollbackJournalErrorCodes.Contains($Code)) { $Code = "UNEXPECTED" }
    $exception = New-Object System.InvalidOperationException("[RJ:$Code] $Detail")
    [void]$script:RollbackJournalIssuedErrors.Add($exception)
    return $exception
}

function Get-RollbackJournalErrorCode {
    # Maps a failure to an allowlisted code. External stages (convert, restore)
    # map by stage only. Otherwise the code is read only from an exception the
    # library issued (New-RollbackJournalFailure), never from text alone, so an
    # error message shaped like "[RJ:...]" from outside the library is
    # UNEXPECTED. Case-sensitive, culture-independent match: under tr-TR
    # PowerShell's -match would not match "I" against [A-Z].
    param($ErrorRecord, [string]$Stage = "")
    if ($script:RollbackJournalExternalStages.ContainsKey($Stage)) {
        return $script:RollbackJournalExternalStages[$Stage]
    }
    $code = "UNEXPECTED"
    $exception = $null
    if ($null -ne $ErrorRecord) { $exception = $ErrorRecord.Exception }
    for ($depth = 0; $depth -lt 4 -and $null -ne $exception; $depth++) {
        if ($script:RollbackJournalIssuedErrors.Contains($exception)) {
            $m = [regex]::Match([string]$exception.Message, '\A\[RJ:([A-Z_]+)\]', [System.Text.RegularExpressions.RegexOptions]::CultureInvariant)
            if ($m.Success -and $script:RollbackJournalErrorCodes.Contains($m.Groups[1].Value)) { $code = $m.Groups[1].Value }
            break
        }
        if ($exception -is [System.Management.Automation.ActionPreferenceStopException] -and $null -ne $exception.ErrorRecord) {
            $exception = $exception.ErrorRecord.Exception
        } else {
            $exception = $exception.InnerException
        }
    }
    if ($code -eq "UNEXPECTED") {
        if ($Stage -eq "cleanup") { $code = "CLEANUP_FAILED" }
        elseif ($Stage -eq "verify") { $code = "RESTORE_UNVERIFIED" }
    }
    return $code
}

function New-RollbackJournalErrorMark {
    # References of the records already in $Error, so records added by a
    # failed operation can be removed again (Clear-RollbackJournalErrorsSince).
    $mark = New-Object 'System.Collections.Generic.HashSet[object]'
    foreach ($record in @($global:Error)) {
        [void]$mark.Add($record)
    }
    return ,$mark
}

function Clear-RollbackJournalErrorsSince {
    # r4: removes from $Error EVERY record added since the mark - no record is
    # kept because of what its text looks like. The boundary functions call this
    # before they raise their single sanitized failure, so that failure is the
    # only record the operation leaves; records from before the call stay.
    param($Mark)
    for ($i = $global:Error.Count - 1; $i -ge 0; $i--) {
        if (-not $Mark.Contains($global:Error[$i])) { $global:Error.RemoveAt($i) }
    }
}

function Split-RollbackJournalRecords {
    # Classifies the records of a call made with all streams redirected
    # (*>&1): ErrorRecords, pipeline output, and the count of other stream
    # records (warning, verbose, debug, information/host), which are dropped.
    param([object[]]$Records)
    $errors = @(); $output = @(); $other = 0
    foreach ($r in @($Records)) {
        if ($r -is [System.Management.Automation.ErrorRecord]) { $errors += ,$r }
        elseif ($r -is [System.Management.Automation.WarningRecord] -or
                $r -is [System.Management.Automation.VerboseRecord] -or
                $r -is [System.Management.Automation.DebugRecord] -or
                $r -is [System.Management.Automation.InformationRecord]) { $other++ }
        else { $output += ,$r }
    }
    return [pscustomobject]@{ Errors = $errors; Output = $output; OtherStreams = $other }
}

# ---------------------------------------------------------------- ACL ------

function New-RollbackJournalDirectorySecurity {
    # Owner BUILTIN\Administrators; protected DACL; Allow FullControl for SYSTEM
    # and BUILTIN\Administrators, inherited by subfolders and files.
    $security = New-Object System.Security.AccessControl.DirectorySecurity
    $security.SetOwner((New-Object System.Security.Principal.SecurityIdentifier($script:RollbackJournalAdminsSid)))
    $security.SetAccessRuleProtection($true, $false)
    $inherit = [System.Security.AccessControl.InheritanceFlags]"ContainerInherit, ObjectInherit"
    $propagate = [System.Security.AccessControl.PropagationFlags]::None
    foreach ($sid in @($script:RollbackJournalSystemSid, $script:RollbackJournalAdminsSid)) {
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
            (New-Object System.Security.Principal.SecurityIdentifier($sid)),
            [System.Security.AccessControl.FileSystemRights]::FullControl,
            $inherit,
            $propagate,
            [System.Security.AccessControl.AccessControlType]::Allow
        )
        $security.AddAccessRule($rule)
    }
    return $security
}

function New-RollbackJournalFileSecurity {
    # Explicit descriptor for every file the journal layer creates: owner
    # BUILTIN\Administrators, protected DACL, Allow FullControl for SYSTEM and
    # BUILTIN\Administrators only.
    $security = New-Object System.Security.AccessControl.FileSecurity
    $security.SetOwner((New-Object System.Security.Principal.SecurityIdentifier($script:RollbackJournalAdminsSid)))
    $security.SetAccessRuleProtection($true, $false)
    foreach ($sid in @($script:RollbackJournalSystemSid, $script:RollbackJournalAdminsSid)) {
        $security.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
            (New-Object System.Security.Principal.SecurityIdentifier($sid)),
            [System.Security.AccessControl.FileSystemRights]::FullControl,
            [System.Security.AccessControl.AccessControlType]::Allow
        )))
    }
    return $security
}

function Test-RollbackJournalSecurity {
    # Directory (default): owner is SYSTEM or BUILTIN\Administrators; the DACL is
    # protected; it holds exactly one explicit Allow FullControl ACE for SYSTEM
    # and one for Administrators, both ContainerInherit+ObjectInherit with no
    # propagation limit, and nothing else.
    # -Leaf (a file inside such a directory): owner is SYSTEM or Administrators;
    # every ACE (explicit or inherited) is an Allow FullControl for SYSTEM or
    # Administrators, and both are present.
    param(
        [Parameter(Mandatory)] $Security,
        [switch]$Leaf
    )

    $sidType = [System.Security.Principal.SecurityIdentifier]
    $allowed = @($script:RollbackJournalSystemSid, $script:RollbackJournalAdminsSid)
    $owner = $Security.GetOwner($sidType)
    if ($null -eq $owner -or $allowed -notcontains $owner.Value) {
        return $false
    }
    if (-not $Leaf -and -not $Security.AreAccessRulesProtected) {
        return $false
    }
    $full = [System.Security.AccessControl.FileSystemRights]::FullControl
    $inherit = [System.Security.AccessControl.InheritanceFlags]"ContainerInherit, ObjectInherit"
    $seen = @{}
    foreach ($rule in @($Security.GetAccessRules($true, $true, $sidType))) {
        if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) { return $false }
        $sid = $rule.IdentityReference.Value
        if ($allowed -notcontains $sid) { return $false }
        if (($rule.FileSystemRights -band $full) -ne $full) { return $false }
        if (-not $Leaf) {
            if ($rule.IsInherited) { return $false }
            if ($rule.InheritanceFlags -ne $inherit) { return $false }
            if ($rule.PropagationFlags -ne [System.Security.AccessControl.PropagationFlags]::None) { return $false }
            if ($seen.ContainsKey($sid)) { return $false }
        }
        $seen[$sid] = $true
    }
    return ($seen.Count -eq 2)
}

function Get-RollbackJournalPathSecurity {
    param([Parameter(Mandatory)] [string]$Path)
    return (Get-Acl -LiteralPath $Path -ErrorAction Stop)
}

function Test-RollbackJournalReparsePoint {
    param([Parameter(Mandatory)] [string]$Path)
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    return (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)
}

function Assert-RollbackJournalPathSecure {
    # Use-time check of a journal directory, journal file, temp file, failure
    # marker or rollback payload root: not a reparse point, and owner + DACL as
    # required by Test-RollbackJournalSecurity.
    param(
        [Parameter(Mandatory)] [string]$Path,
        [switch]$Leaf,
        [switch]$AllowInherited
    )
    if (Test-RollbackJournalReparsePoint -Path $Path) {
        throw (New-RollbackJournalFailure -Code "PATH_REPARSE" -Detail "rollback journal path is a reparse point: $Path")
    }
    # AllowInherited: an intermediate directory below the anchor may carry the
    # anchor's inherited SYSTEM/Administrators ACEs; owner and the exact
    # principal/rights set are still required (same rules as -Leaf).
    if (-not (Test-RollbackJournalSecurity -Security (Get-RollbackJournalPathSecurity -Path $Path) -Leaf:($Leaf -or $AllowInherited))) {
        throw (New-RollbackJournalFailure -Code "PATH_UNTRUSTED" -Detail "rollback journal path is not owned by and restricted to SYSTEM/Administrators: $Path")
    }
}

function New-RollbackJournalDirectory {
    # Creates the directory with its protected descriptor in the same call, so
    # it is never visible with an inherited or default DACL. Refuses an
    # existing path (an existing directory is verified, never taken over).
    param([Parameter(Mandatory)] [string]$Path)
    if (Test-Path -LiteralPath $Path) {
        throw (New-RollbackJournalFailure -Code "DIR_EXISTS" -Detail "rollback journal directory already exists: $Path")
    }
    $security = New-RollbackJournalDirectorySecurity
    if ($null -eq $security) {
        throw (New-RollbackJournalFailure -Code "DESCRIPTOR_MISSING" -Detail "no security descriptor for a new journal directory")
    }
    [System.IO.Directory]::CreateDirectory($Path, $security) | Out-Null
}

function Assert-RollbackJournalAncestry {
    # Trusted path chain for a journal directory or rollback payload: Path must
    # lie strictly below the anchor (ProgramData\EndpointAgent); no existing
    # ancestor up to the drive root may be a reparse point; the anchor and every
    # directory between it and Path must be owned by and limited to SYSTEM and
    # Administrators (inherited ACEs allowed). Path itself is checked by the
    # caller.
    param([Parameter(Mandatory)] [string]$Path)
    $anchor = [System.IO.Path]::GetFullPath((Get-RollbackJournalAnchor)).TrimEnd('\')
    $full = [System.IO.Path]::GetFullPath($Path).TrimEnd('\')
    if (-not $full.StartsWith($anchor + '\', [System.StringComparison]::OrdinalIgnoreCase)) {
        throw (New-RollbackJournalFailure -Code "PATH_OUTSIDE_ANCHOR" -Detail "path is not below the EndpointAgent anchor: $Path")
    }
    if (-not (Test-Path -LiteralPath $anchor -PathType Container)) {
        throw (New-RollbackJournalFailure -Code "ANCHOR_MISSING" -Detail "EndpointAgent anchor directory is missing: $anchor")
    }
    $dir = [System.IO.Directory]::GetParent($full)
    while ($null -ne $dir) {
        $current = $dir.FullName.TrimEnd('\')
        if ($dir.Exists) {
            if (($dir.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw (New-RollbackJournalFailure -Code "PATH_REPARSE" -Detail "an ancestor is a reparse point: $current")
            }
            if ($current.Equals($anchor, [System.StringComparison]::OrdinalIgnoreCase) -or
                $current.StartsWith($anchor + '\', [System.StringComparison]::OrdinalIgnoreCase)) {
                Assert-RollbackJournalPathSecure -Path $current -AllowInherited
            }
        } elseif ($current.Length -ge $anchor.Length) {
            throw (New-RollbackJournalFailure -Code "PATH_MISSING" -Detail "an ancestor below the anchor is missing: $current")
        }
        $dir = $dir.Parent
    }
}

# --------------------------------------------------- snapshot <-> document ---

function ConvertTo-RollbackJournalSnapshotDocument {
    # install.ps1 snapshot object -> plain, JSON-serializable ordered hashtable.
    param([Parameter(Mandatory)] $Snapshot)

    $acl = @()
    foreach ($entry in @($Snapshot.InstallTreeAcl)) {
        $acl += [ordered]@{
            RelativePath = [string]$entry.RelativePath
            IsContainer  = [bool]($entry.Acl -is [System.Security.AccessControl.DirectorySecurity])
            Sddl         = [string]$entry.Sddl
            CanonicalAcl = [string]$entry.CanonicalAcl
        }
    }
    $actions = @()
    foreach ($action in @($Snapshot.FailurePolicy.Actions)) {
        if ($null -eq $action) { continue }
        $actions += [ordered]@{ Type = [int]$action.Type; Delay = [uint32]$action.Delay }
    }
    $entries = @()
    foreach ($e in @($Snapshot.Environment.Entries)) {
        if ($null -ne $e) { $entries += [string]$e }
    }

    return [ordered]@{
        Name                = [string]$Snapshot.Name
        InstallPath         = [string]$Snapshot.InstallPath
        RollbackRoot        = [string]$Snapshot.RollbackRoot
        RollbackInstallPath = [string]$Snapshot.RollbackInstallPath
        BinarySha256        = [string]$Snapshot.BinarySha256
        Environment         = [ordered]@{
            Exists  = [bool]$Snapshot.Environment.Exists
            Entries = $entries
        }
        DisplayName         = [string]$Snapshot.DisplayName
        Description         = [string]$Snapshot.Description
        StartValue          = [int]$Snapshot.StartValue
        StartMode           = [string]$Snapshot.StartMode
        DelayedAutoStart    = [bool]$Snapshot.DelayedAutoStart
        WasRunning          = [bool]$Snapshot.WasRunning
        FailurePolicy       = [ordered]@{
            ResetPeriod      = [uint32]$Snapshot.FailurePolicy.ResetPeriod
            RebootMessage    = [string]$Snapshot.FailurePolicy.RebootMessage
            Command          = [string]$Snapshot.FailurePolicy.Command
            NonCrashFailures = [bool]$Snapshot.FailurePolicy.NonCrashFailures
            Actions          = $actions
        }
        ServiceSddl         = [string]$Snapshot.ServiceSddl
        InstallTreeAcl      = $acl
    }
}

function ConvertFrom-RollbackJournalSnapshotDocument {
    # Document -> object with the exact property names install.ps1's
    # Restore-ServiceReplacementSnapshot reads. ACLs are rebuilt from SDDL.
    # FailurePolicyFactory (optional) turns the plain policy fields into the
    # native EndpointAgentInstaller.ServiceFailurePolicy that install.ps1's
    # Restore-ServiceFailurePolicy expects; without it the plain fields are kept.
    param(
        [Parameter(Mandatory)] $Document,
        [scriptblock]$FailurePolicyFactory = $null
    )

    $treeAcl = @()
    foreach ($entry in @($Document.InstallTreeAcl)) {
        if ($null -eq $entry) { continue }
        $security = if ([bool]$entry.IsContainer) {
            New-Object System.Security.AccessControl.DirectorySecurity
        } else {
            New-Object System.Security.AccessControl.FileSecurity
        }
        $security.SetSecurityDescriptorSddlForm([string]$entry.Sddl)
        $treeAcl += [pscustomobject]@{
            RelativePath = [string]$entry.RelativePath
            Acl          = $security
            Sddl         = [string]$entry.Sddl
            CanonicalAcl = [string]$entry.CanonicalAcl
        }
    }
    $actions = @()
    foreach ($action in @($Document.FailurePolicy.Actions)) {
        if ($null -eq $action) { continue }
        $actions += [pscustomobject]@{ Type = [int]$action.Type; Delay = [uint32]$action.Delay }
    }
    $policy = [pscustomobject]@{
        ResetPeriod      = [uint32]$Document.FailurePolicy.ResetPeriod
        RebootMessage    = [string]$Document.FailurePolicy.RebootMessage
        Command          = [string]$Document.FailurePolicy.Command
        NonCrashFailures = [bool]$Document.FailurePolicy.NonCrashFailures
        Actions          = $actions
    }
    if ($null -ne $FailurePolicyFactory) {
        $policy = & $FailurePolicyFactory $policy
    }
    $entries = @()
    foreach ($e in @($Document.Environment.Entries)) {
        if ($null -ne $e) { $entries += [string]$e }
    }

    return [pscustomobject]@{
        Name                = [string]$Document.Name
        InstallPath         = [string]$Document.InstallPath
        RollbackRoot        = [string]$Document.RollbackRoot
        RollbackInstallPath = [string]$Document.RollbackInstallPath
        BinarySha256        = [string]$Document.BinarySha256
        Environment         = [pscustomobject]@{
            Exists  = [bool]$Document.Environment.Exists
            Entries = $entries
        }
        DisplayName         = [string]$Document.DisplayName
        Description         = [string]$Document.Description
        StartValue          = [int]$Document.StartValue
        StartMode           = [string]$Document.StartMode
        DelayedAutoStart    = [bool]$Document.DelayedAutoStart
        WasRunning          = [bool]$Document.WasRunning
        FailurePolicy       = $policy
        ServiceSddl         = [string]$Document.ServiceSddl
        InstallTreeAcl      = $treeAcl
    }
}

function ConvertTo-NativeServiceFailurePolicy {
    # Factory for ConvertFrom-RollbackJournalSnapshotDocument once install.ps1's
    # Initialize-ServiceFailurePolicyNative has loaded the native type.
    param([Parameter(Mandatory)] $Fields)

    if ($null -eq ("EndpointAgentInstaller.ServiceFailurePolicy" -as [type])) {
        throw "EndpointAgentInstaller.ServiceFailurePolicy is not loaded (call Initialize-ServiceFailurePolicyNative first)"
    }
    $policy = New-Object EndpointAgentInstaller.ServiceFailurePolicy
    $policy.ResetPeriod = [uint32]$Fields.ResetPeriod
    $policy.RebootMessage = [string]$Fields.RebootMessage
    $policy.Command = [string]$Fields.Command
    $policy.NonCrashFailures = [bool]$Fields.NonCrashFailures
    $list = New-Object System.Collections.Generic.List[EndpointAgentInstaller.ServiceFailureAction]
    foreach ($a in @($Fields.Actions)) {
        if ($null -eq $a) { continue }
        $item = New-Object EndpointAgentInstaller.ServiceFailureAction
        $item.Type = [int]$a.Type
        $item.Delay = [uint32]$a.Delay
        $list.Add($item)
    }
    $policy.Actions = $list.ToArray()
    return $policy
}

# --------------------------------------------------------- protection ------

function Protect-RollbackJournalPayload {
    param([Parameter(Mandatory)] [string]$Json)
    $plain = [System.Text.Encoding]::UTF8.GetBytes($Json)
    try {
        $blob = [System.Security.Cryptography.ProtectedData]::Protect(
            $plain,
            $script:RollbackJournalEntropy,
            [System.Security.Cryptography.DataProtectionScope]::LocalMachine
        )
        return [Convert]::ToBase64String($blob)
    } finally {
        [Array]::Clear($plain, 0, $plain.Length)
    }
}

function Unprotect-RollbackJournalPayload {
    param([Parameter(Mandatory)] [string]$Payload)
    try {
        $blob = [Convert]::FromBase64String($Payload)
    } catch {
        throw (New-RollbackJournalFailure -Code "JOURNAL_TAMPERED" -Detail "rollback journal payload is not valid base64")
    }
    try {
        $plain = [System.Security.Cryptography.ProtectedData]::Unprotect(
            $blob,
            $script:RollbackJournalEntropy,
            [System.Security.Cryptography.DataProtectionScope]::LocalMachine
        )
    } catch {
        throw (New-RollbackJournalFailure -Code "JOURNAL_TAMPERED" -Detail "rollback journal payload cannot be decrypted (tampered, foreign machine or wrong entropy)")
    }
    try {
        return [System.Text.Encoding]::UTF8.GetString($plain)
    } finally {
        [Array]::Clear($plain, 0, $plain.Length)
    }
}

# ------------------------------------------------------------ journal ------

function Write-RollbackJournalFile {
    # Writes Bytes to Path inside an already verified journal directory: a new
    # temp file is created with its protected descriptor (CreateNew), verified,
    # and only then moved over Path. NoReplace refuses an existing Path.
    param(
        [Parameter(Mandatory)] [string]$Path,
        [Parameter(Mandatory)] [byte[]]$Bytes,
        [switch]$NoReplace
    )
    $dir = Split-Path -Parent $Path
    $tmp = Join-Path $dir ("journal.tmp-" + [guid]::NewGuid().ToString("N"))
    try {
        $security = New-RollbackJournalFileSecurity
        if ($null -eq $security) {
            # Never fall back to default permissions: no descriptor, no file.
            throw (New-RollbackJournalFailure -Code "DESCRIPTOR_MISSING" -Detail "no security descriptor for a new journal file")
        }
        $stream = New-Object System.IO.FileStream($tmp, [System.IO.FileMode]::CreateNew,
            [System.Security.AccessControl.FileSystemRights]::Write, [System.IO.FileShare]::None,
            4096, [System.IO.FileOptions]::None, $security)
        try { $stream.Write($Bytes, 0, $Bytes.Length) } finally { $stream.Dispose() }
        Assert-RollbackJournalPathSecure -Path $tmp -Leaf
        if (Test-Path -LiteralPath $Path) {
            if ($NoReplace) {
                throw (New-RollbackJournalFailure -Code "FILE_EXISTS" -Detail "rollback journal file already exists: $Path")
            }
            Assert-RollbackJournalPathSecure -Path $Path -Leaf
            Remove-Item -LiteralPath $Path -Force -ErrorAction Stop
        }
        Move-Item -LiteralPath $tmp -Destination $Path -ErrorAction Stop
        Assert-RollbackJournalPathSecure -Path $Path -Leaf
    } finally {
        if (Test-Path -LiteralPath $tmp) {
            Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        }
    }
}

function Get-RollbackJournalPath {
    param([Parameter(Mandatory)] [string]$JournalRoot)
    return (Join-Path $JournalRoot $script:RollbackJournalFileName)
}

function Write-RollbackJournal {
    # Persists the snapshot document. Refuses to overwrite an existing journal:
    # one means a previous transaction was neither committed nor rolled back.
    # Failures surface only as "MSI rollback journal write FAILED: <CODE> (stage
    # <stage>)"; raw error records it caused are removed from $Error.
    param(
        [Parameter(Mandatory)] [string]$JournalRoot,
        [Parameter(Mandatory)] $SnapshotDocument
    )

    $ErrorActionPreference = "Stop"
    $mark = New-RollbackJournalErrorMark
    $stage = "precheck"
    $failure = $null
    try {
        $journalPath = Get-RollbackJournalPath -JournalRoot $JournalRoot
        if (Test-Path -LiteralPath $journalPath) {
            throw (New-RollbackJournalFailure -Code "JOURNAL_EXISTS" -Detail "rollback journal already exists (unresolved previous transaction): $journalPath")
        }
        $stage = "ancestry"
        Assert-RollbackJournalAncestry -Path $JournalRoot
        $stage = "directory"
        if (-not (Test-Path -LiteralPath $JournalRoot)) {
            New-RollbackJournalDirectory -Path $JournalRoot
        }
        Assert-RollbackJournalPathSecure -Path $JournalRoot

        $stage = "encrypt"
        $inner = [ordered]@{
            format     = $script:RollbackJournalFormat
            version    = $script:RollbackJournalVersion
            createdUtc = (Get-Date).ToUniversalTime().ToString("o")
            snapshot   = $SnapshotDocument
        }
        $innerJson = ConvertTo-Json -InputObject $inner -Depth 12 -Compress
        $envelope = [ordered]@{
            format     = $script:RollbackJournalFormat
            version    = $script:RollbackJournalVersion
            protection = $script:RollbackJournalProtection
            payload    = (Protect-RollbackJournalPayload -Json $innerJson)
        }
        $innerJson = $null
        $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes((ConvertTo-Json -InputObject $envelope -Compress))
        $stage = "file"
        Write-RollbackJournalFile -Path $journalPath -Bytes $bytes -NoReplace
        return $journalPath
    } catch {
        $code = Get-RollbackJournalErrorCode -ErrorRecord $_ -Stage $stage
        $failure = "MSI rollback journal write FAILED: $code (stage $stage)."
    } finally {
        Clear-RollbackJournalErrorsSince -Mark $mark
    }
    # Raised after the purge: the only record this call leaves in $Error.
    throw $failure
}

function Read-RollbackJournal {
    # Returns the snapshot document. Every structural problem fails closed.
    param([Parameter(Mandatory)] [string]$JournalRoot)

    $journalPath = Get-RollbackJournalPath -JournalRoot $JournalRoot
    if (-not (Test-Path -LiteralPath $journalPath)) {
        throw (New-RollbackJournalFailure -Code "JOURNAL_MISSING" -Detail "rollback journal not found: $journalPath")
    }
    Assert-RollbackJournalAncestry -Path $JournalRoot
    Assert-RollbackJournalPathSecure -Path $JournalRoot
    Assert-RollbackJournalPathSecure -Path $journalPath -Leaf
    try {
        $envelope = [System.IO.File]::ReadAllText($journalPath) | ConvertFrom-Json
    } catch {
        throw (New-RollbackJournalFailure -Code "JOURNAL_MALFORMED" -Detail "rollback journal envelope is malformed: $journalPath")
    }
    if ($null -eq $envelope -or
        [string]$envelope.format -cne $script:RollbackJournalFormat -or
        [string]$envelope.version -ne [string]$script:RollbackJournalVersion -or
        [string]$envelope.protection -cne $script:RollbackJournalProtection -or
        [string]::IsNullOrWhiteSpace([string]$envelope.payload)) {
        throw (New-RollbackJournalFailure -Code "JOURNAL_UNSUPPORTED" -Detail "rollback journal envelope is malformed or of an unsupported version: $journalPath")
    }
    $innerJson = Unprotect-RollbackJournalPayload -Payload ([string]$envelope.payload)
    try {
        $inner = $innerJson | ConvertFrom-Json
    } catch {
        throw (New-RollbackJournalFailure -Code "JOURNAL_MALFORMED" -Detail "rollback journal content is malformed: $journalPath")
    } finally {
        $innerJson = $null
    }
    if ($null -eq $inner -or
        [string]$inner.format -cne $script:RollbackJournalFormat -or
        [string]$inner.version -ne [string]$script:RollbackJournalVersion -or
        $null -eq $inner.snapshot -or
        [string]::IsNullOrWhiteSpace([string]$inner.snapshot.Name)) {
        throw (New-RollbackJournalFailure -Code "JOURNAL_UNSUPPORTED" -Detail "rollback journal content is malformed or of an unsupported version: $journalPath")
    }
    return $inner.snapshot
}

function Assert-RollbackPayloadPath {
    # A journal may only make us delete a payload that install.ps1 created.
    param([Parameter(Mandatory)] [string]$Path)
    $parent = (Get-RollbackJournalPayloadParent).TrimEnd('\') + '\'
    $full = [System.IO.Path]::GetFullPath($Path)
    if (-not $full.StartsWith($parent, [System.StringComparison]::OrdinalIgnoreCase) -or
        $full.Length -le $parent.Length) {
        throw (New-RollbackJournalFailure -Code "PAYLOAD_OUTSIDE" -Detail "rollback payload path is outside the protected rollback directory: $Path")
    }
    return $full
}

function Assert-RollbackPayloadSecure {
    # The payload a journal points to must lie inside the protected rollback
    # directory below a trusted ancestor chain, its root must be owned by and
    # restricted to SYSTEM/Administrators, and every entry in it must be owned
    # by and limited to SYSTEM/Administrators and must not be a reparse point
    # (so neither restore nor delete can be redirected).
    # -ForRestore additionally requires the payload to exist, binds the restore
    # source (RollbackInstallPath) to <payload>\install, and binds the restore
    # target (InstallPath) to the fixed MSI install directory.
    # Returns the full payload path, or "" when (commit only) there is none.
    param(
        [Parameter(Mandatory)] $Document,
        [switch]$ForRestore
    )
    $payload = [string]$Document.RollbackRoot
    if ([string]::IsNullOrWhiteSpace($payload)) {
        if ($ForRestore) { throw (New-RollbackJournalFailure -Code "PAYLOAD_MISSING" -Detail "journal names no rollback payload") }
        return ""
    }
    $payload = Assert-RollbackPayloadPath -Path $payload
    if (-not (Test-Path -LiteralPath $payload)) {
        if ($ForRestore) { throw (New-RollbackJournalFailure -Code "PAYLOAD_MISSING" -Detail "rollback payload is missing: $payload") }
        return $payload
    }
    Assert-RollbackJournalAncestry -Path $payload
    Assert-RollbackJournalPathSecure -Path $payload
    $pending = New-Object System.Collections.Stack
    $pending.Push((New-Object System.IO.DirectoryInfo($payload)))
    while ($pending.Count -gt 0) {
        $dir = $pending.Pop()
        foreach ($entry in $dir.EnumerateFileSystemInfos()) {
            if (($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw (New-RollbackJournalFailure -Code "PAYLOAD_REPARSE" -Detail "rollback payload contains a reparse point: $($entry.FullName)")
            }
            if (-not (Test-RollbackJournalSecurity -Security (Get-RollbackJournalPathSecurity -Path $entry.FullName) -Leaf)) {
                throw (New-RollbackJournalFailure -Code "PAYLOAD_UNTRUSTED" -Detail "rollback payload entry is not owned by and limited to SYSTEM/Administrators: $($entry.FullName)")
            }
            if ($entry -is [System.IO.DirectoryInfo]) {
                $pending.Push($entry)
            }
        }
    }
    if ($ForRestore) {
        $expectedSource = [System.IO.Path]::GetFullPath((Join-Path $payload "install")).TrimEnd('\')
        $source = [string]$Document.RollbackInstallPath
        if ([string]::IsNullOrWhiteSpace($source) -or
            -not [System.IO.Path]::GetFullPath($source).TrimEnd('\').Equals($expectedSource, [System.StringComparison]::OrdinalIgnoreCase)) {
            throw (New-RollbackJournalFailure -Code "PAYLOAD_UNBOUND" -Detail "restore source is not the verified payload's install directory")
        }
        if (-not (Test-Path -LiteralPath $expectedSource -PathType Container)) {
            throw (New-RollbackJournalFailure -Code "PAYLOAD_MISSING" -Detail "rollback payload install directory is missing")
        }
        # r4: the payload binary must be the one the snapshot recorded.
        $payloadBinary = Join-Path $expectedSource "endpoint-agent.exe"
        if (-not (Test-Path -LiteralPath $payloadBinary -PathType Leaf)) {
            throw (New-RollbackJournalFailure -Code "PAYLOAD_MISSING" -Detail "rollback payload binary is missing")
        }
        if (-not (Test-RollbackJournalSha256 -Value ([string]$Document.BinarySha256)) -or
            -not (Get-RollbackJournalFileSha256 -Path $payloadBinary).Equals(([string]$Document.BinarySha256).ToLowerInvariant(), [System.StringComparison]::Ordinal)) {
            throw (New-RollbackJournalFailure -Code "PAYLOAD_MISMATCH" -Detail "rollback payload binary does not match the journaled hash")
        }
        $expectedTarget = [System.IO.Path]::GetFullPath((Get-RollbackJournalRestoreTarget)).TrimEnd('\')
        $target = [string]$Document.InstallPath
        if ([string]::IsNullOrWhiteSpace($target) -or
            -not [System.IO.Path]::GetFullPath($target).TrimEnd('\').Equals($expectedTarget, [System.StringComparison]::OrdinalIgnoreCase)) {
            throw (New-RollbackJournalFailure -Code "TARGET_UNTRUSTED" -Detail "restore target is not the fixed MSI install directory")
        }
        $t = New-Object System.IO.DirectoryInfo($expectedTarget)
        while ($null -ne $t) {
            if ($t.Exists -and (($t.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)) {
                throw (New-RollbackJournalFailure -Code "TARGET_REPARSE" -Detail "restore target or an ancestor is a reparse point")
            }
            $t = $t.Parent
        }
    }
    return $payload
}

function Test-RollbackJournalSha256 {
    param([string]$Value)
    return [regex]::IsMatch($Value, '\A[0-9a-fA-F]{64}\z', [System.Text.RegularExpressions.RegexOptions]::CultureInvariant)
}

function Get-RollbackJournalFileSha256 {
    param([Parameter(Mandatory)] [string]$Path)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
    try {
        return ((@($sha.ComputeHash($stream)) | ForEach-Object { $_.ToString("x2", [System.Globalization.CultureInfo]::InvariantCulture) }) -join "")
    } finally {
        $stream.Dispose()
        $sha.Dispose()
    }
}

function Get-RollbackJournalTreeManifest {
    # Culture-independent manifest of a directory tree: one line per directory
    # ("D|<relative path>") and per file ("F|<relative path>|<length>|<sha256>"),
    # sorted ordinally. r5: relative paths are kept exactly as the file system
    # returns them (no case folding, no normalization), so two lines are equal
    # only if the names are the same UTF-16 string (Codex r4 P2-3b). A reparse
    # point anywhere in the tree (or the root itself) fails with
    # RESTORE_UNVERIFIED.
    param([Parameter(Mandatory)] [string]$Root)
    $rootInfo = New-Object System.IO.DirectoryInfo($Root)
    if (-not $rootInfo.Exists -or (($rootInfo.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)) {
        throw (New-RollbackJournalFailure -Code "RESTORE_UNVERIFIED" -Detail "tree root is missing or a reparse point")
    }
    $prefix = $rootInfo.FullName.TrimEnd('\').Length + 1
    $lines = New-Object 'System.Collections.Generic.List[string]'
    $pending = New-Object System.Collections.Stack
    $pending.Push($rootInfo)
    while ($pending.Count -gt 0) {
        $dir = $pending.Pop()
        foreach ($entry in $dir.EnumerateFileSystemInfos()) {
            if (($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw (New-RollbackJournalFailure -Code "RESTORE_UNVERIFIED" -Detail "tree contains a reparse point")
            }
            $relative = $entry.FullName.Substring($prefix)
            if ($entry -is [System.IO.DirectoryInfo]) {
                $lines.Add("D|$relative")
                $pending.Push($entry)
            } else {
                $lines.Add("F|$relative|$($entry.Length.ToString([System.Globalization.CultureInfo]::InvariantCulture))|$(Get-RollbackJournalFileSha256 -Path $entry.FullName)")
            }
        }
    }
    $sorted = $lines.ToArray()
    [System.Array]::Sort($sorted, [System.StringComparer]::Ordinal)
    return ,$sorted
}

function Test-RollbackJournalManifestEqual {
    # r5: ordinal, element by element. PowerShell -ceq/-cne on strings compare
    # with the current culture, which treats canonically equivalent but
    # different Unicode sequences (U+00E9 vs U+0065 U+0301) as equal, while
    # Windows keeps them as two different files (Codex r4 P2-3b).
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [string[]]$Expected,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [string[]]$Actual
    )
    if ($Expected.Length -ne $Actual.Length) { return $false }
    for ($i = 0; $i -lt $Expected.Length; $i++) {
        if (-not [string]::Equals($Expected[$i], $Actual[$i], [System.StringComparison]::Ordinal)) { return $false }
    }
    return $true
}

function Assert-RollbackRestoreVerified {
    # r4 success condition, checked by the library itself after the action
    # confirmed: the fixed restore target (no reparse point in it or above it)
    # holds exactly the verified payload's install tree - same directories, same
    # files, same lengths and SHA-256 - and its binary has the journaled hash.
    # r5: the expected tree is the -Reference manifest taken at payload-check,
    # BEFORE the action ran, so the action cannot change what the target is
    # compared with (Codex r4 P2-3a). The payload must also still equal that
    # reference: if the source changed during the restore it can no longer be
    # verified, and the evidence is kept.
    # This verifies the file part of the restore independently of what the
    # action reports. Service metadata (SDDL, Environment, failure policy, start
    # mode) is not observable here; install.ps1's restore asserts it itself.
    param(
        [Parameter(Mandatory)] $Document,
        [Parameter(Mandatory)] [string]$Payload,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [string[]]$Reference
    )
    $target = [System.IO.Path]::GetFullPath((Get-RollbackJournalRestoreTarget)).TrimEnd('\')
    $t = New-Object System.IO.DirectoryInfo($target)
    while ($null -ne $t) {
        if ($t.Exists -and (($t.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)) {
            throw (New-RollbackJournalFailure -Code "RESTORE_UNVERIFIED" -Detail "restore target or an ancestor is a reparse point")
        }
        $t = $t.Parent
    }
    $actual = Get-RollbackJournalTreeManifest -Root $target
    if (-not (Test-RollbackJournalManifestEqual -Expected $Reference -Actual $actual)) {
        throw (New-RollbackJournalFailure -Code "RESTORE_UNVERIFIED" -Detail "restored install tree differs from the verified payload")
    }
    $source = Get-RollbackJournalTreeManifest -Root (Join-Path $Payload "install")
    if (-not (Test-RollbackJournalManifestEqual -Expected $Reference -Actual $source)) {
        throw (New-RollbackJournalFailure -Code "RESTORE_UNVERIFIED" -Detail "rollback payload changed during the restore")
    }
    $binary = Join-Path $target "endpoint-agent.exe"
    if (-not (Test-RollbackJournalSha256 -Value ([string]$Document.BinarySha256)) -or
        -not (Test-Path -LiteralPath $binary -PathType Leaf) -or
        -not (Get-RollbackJournalFileSha256 -Path $binary).Equals(([string]$Document.BinarySha256).ToLowerInvariant(), [System.StringComparison]::Ordinal)) {
        throw (New-RollbackJournalFailure -Code "RESTORE_UNVERIFIED" -Detail "restored binary does not match the journaled hash")
    }
}

function Remove-RollbackJournalArtifacts {
    param(
        [Parameter(Mandatory)] [string]$JournalRoot,
        [Parameter(Mandatory)] $Document
    )
    $payload = Assert-RollbackPayloadSecure -Document $Document
    if (-not [string]::IsNullOrWhiteSpace($payload)) {
        if (Test-Path -LiteralPath $payload) {
            Remove-Item -LiteralPath $payload -Recurse -Force -ErrorAction Stop
        }
    }
    $journalPath = Get-RollbackJournalPath -JournalRoot $JournalRoot
    if (Test-Path -LiteralPath $journalPath) {
        Remove-Item -LiteralPath $journalPath -Force -ErrorAction Stop
    }
    $marker = Join-Path $JournalRoot $script:RollbackJournalFailureFileName
    if (Test-Path -LiteralPath $marker) {
        Remove-Item -LiteralPath $marker -Force -ErrorAction Stop
    }
    if ((Test-Path -LiteralPath $JournalRoot) -and
        @(Get-ChildItem -LiteralPath $JournalRoot -Force).Count -eq 0) {
        Remove-Item -LiteralPath $JournalRoot -Force -ErrorAction SilentlyContinue
    }
}

function Complete-RollbackJournalCommit {
    # Commit custom-action body: the MSI transaction has committed, so the old
    # runtime will never be restored; drop the journal and the payload.
    # Failures surface only as "MSI rollback journal commit FAILED: <CODE>
    # (stage <stage>)"; raw error records it caused are removed from $Error.
    param([string]$JournalRoot = (Get-RollbackJournalDefaultRoot))

    $ErrorActionPreference = "Stop"
    $mark = New-RollbackJournalErrorMark
    $stage = "read"
    $failure = $null
    try {
        if (-not (Test-Path -LiteralPath (Get-RollbackJournalPath -JournalRoot $JournalRoot))) {
            return "no-journal"
        }
        $document = Read-RollbackJournal -JournalRoot $JournalRoot
        $stage = "cleanup"
        Remove-RollbackJournalArtifacts -JournalRoot $JournalRoot -Document $document
        return "committed"
    } catch {
        $code = Get-RollbackJournalErrorCode -ErrorRecord $_ -Stage $stage
        $failure = "MSI rollback journal commit FAILED: $code (stage $stage)."
    } finally {
        Clear-RollbackJournalErrorsSince -Mark $mark
    }
    throw $failure
}

function Get-RollbackJournalSafeServiceName {
    param([string]$Name)
    if ([regex]::IsMatch($Name, $script:RollbackJournalServiceNamePattern, [System.Text.RegularExpressions.RegexOptions]::CultureInvariant)) {
        return $Name
    }
    return "<unrecognized>"
}

function Get-RollbackJournalSafePayloadRef {
    # Only the payload directory's leaf name, and only if it is a plain name.
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return "<none>" }
    $leaf = Split-Path -Leaf $Path
    if ([regex]::IsMatch($leaf, $script:RollbackJournalPayloadLeafPattern, [System.Text.RegularExpressions.RegexOptions]::CultureInvariant)) { return $leaf }
    return "<unrecognized>"
}

function Invoke-RollbackJournalRestore {
    # Rollback custom-action body. RestoreAction receives the restored snapshot
    # object (the shape install.ps1's Restore-ServiceReplacementSnapshot takes)
    # and must return exactly one $true after a verified restore.
    #
    # The conversion (including FailurePolicyFactory) and the RestoreAction run
    # with every PowerShell stream redirected into this function (*>&1): their
    # warning, verbose, debug, information and host records are dropped, never
    # re-emitted. Success requires no exception, no ErrorRecord from any session
    # state (module-bound code included), exactly one [bool]$true of output and
    # (r4) Assert-RollbackRestoreVerified: the target tree equals the verified
    # payload tree and the binary has the journaled hash (r5: the payload tree
    # is fixed in memory before the action runs, names compared ordinally). Only then are journal
    # and payload removed. On any failure both are kept,
    # a failure marker is written once the journal has been read, and the only
    # error surfaced is "MSI runtime rollback FAILED: <CODE> (stage <stage>)";
    # raw error records the attempt caused are removed from $Error.
    # Out of scope (integration, documented): text written directly to the host
    # UI (Out-Host, [Console]) bypasses PowerShell streams.
    param(
        [string]$JournalRoot = (Get-RollbackJournalDefaultRoot),
        [Parameter(Mandatory)] [scriptblock]$RestoreAction,
        [scriptblock]$FailurePolicyFactory = $null
    )

    $ErrorActionPreference = "Stop"
    $mark = New-RollbackJournalErrorMark
    $stage = "read"
    $document = $null
    $payload = ""
    $failure = $null
    try {
        if (-not (Test-Path -LiteralPath (Get-RollbackJournalPath -JournalRoot $JournalRoot))) {
            return "no-journal"
        }
        $document = Read-RollbackJournal -JournalRoot $JournalRoot

        $stage = "payload-check"
        $payload = Assert-RollbackPayloadSecure -Document $document -ForRestore
        # r5: fix the expected install tree now, before any external code runs.
        $reference = Get-RollbackJournalTreeManifest -Root (Join-Path $payload "install")

        $stage = "convert"
        $converted = Split-RollbackJournalRecords -Records @(
            ConvertFrom-RollbackJournalSnapshotDocument -Document $document -FailurePolicyFactory $FailurePolicyFactory *>&1)
        if ($converted.Errors.Count -ne 0 -or $converted.Output.Count -ne 1) {
            throw (New-RollbackJournalFailure -Code "CONVERT_FAILED" -Detail "snapshot conversion reported errors")
        }
        $snapshot = $converted.Output[0]

        $stage = "restore"
        $restored = Split-RollbackJournalRecords -Records @(& $RestoreAction $snapshot *>&1)
        if ($restored.Errors.Count -ne 0) {
            throw (New-RollbackJournalFailure -Code "RESTORE_FAILED" -Detail "restore action reported errors")
        }

        $stage = "confirm"
        if ($restored.Output.Count -ne 1 -or $restored.Output[0] -isnot [bool] -or -not $restored.Output[0]) {
            throw (New-RollbackJournalFailure -Code "RESTORE_UNCONFIRMED" -Detail "restore action did not confirm success")
        }

        # r4: the action's $true is necessary, not sufficient. Errors it
        # suppressed (SilentlyContinue, Ignore, unchecked native exit codes) are
        # invisible here, so before anything is deleted the library checks the
        # restored install tree itself against the verified payload.
        $stage = "verify"
        Assert-RollbackRestoreVerified -Document $document -Payload $payload -Reference $reference

        $stage = "cleanup"
        Remove-RollbackJournalArtifacts -JournalRoot $JournalRoot -Document $document
        return "restored"
    } catch {
        $code = Get-RollbackJournalErrorCode -ErrorRecord $_ -Stage $stage
        $markerNote = " No failure marker was written."
        if ($null -ne $document -and $stage -ne "cleanup") {
            # The journal directory was verified by Read-RollbackJournal.
            $marker = [ordered]@{
                format     = "endpoint-agent-msi-rollback-failure"
                failedUtc  = (Get-Date).ToUniversalTime().ToString("o")
                service    = (Get-RollbackJournalSafeServiceName -Name ([string]$document.Name))
                payloadRef = (Get-RollbackJournalSafePayloadRef -Path ([string]$document.RollbackRoot))
                errorCode  = $code
                stage      = $stage
                evidence   = "journal.json (DPAPI LocalMachine) + rollback payload retained for operator recovery"
            }
            try {
                Write-RollbackJournalFile `
                    -Path (Join-Path $JournalRoot $script:RollbackJournalFailureFileName) `
                    -Bytes ((New-Object System.Text.UTF8Encoding($false)).GetBytes((ConvertTo-Json -InputObject $marker -Compress)))
                $markerNote = " Protected recovery evidence retained; see rollback-failed.json in the rollback journal directory."
            } catch {
                $markerNote = " Protected recovery evidence retained; the failure marker could not be written."
            }
        }
        $failure = "MSI runtime rollback FAILED: $code (stage $stage).$markerNote"
    } finally {
        Clear-RollbackJournalErrorsSince -Mark $mark
    }
    # Raised after the purge: the only record this call leaves in $Error.
    throw $failure
}
