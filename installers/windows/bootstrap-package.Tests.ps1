# EndpointAgent bootstrap-package.ps1 helper tests.
#
# Scope: pure helper functions only. The bootstrap entry point downloads and
# installs the package, so tests import selected functions from the PowerShell
# AST instead of dot-sourcing the script.

$script:bootstrapSource = Get-Content -LiteralPath (Join-Path $PSScriptRoot "bootstrap-package.ps1") -Raw
$bootstrapTokens = $null
$bootstrapParseErrors = $null
$script:bootstrapAst = [System.Management.Automation.Language.Parser]::ParseInput(
    $script:bootstrapSource,
    [ref]$bootstrapTokens,
    [ref]$bootstrapParseErrors
)
if ($bootstrapParseErrors -and $bootstrapParseErrors.Count -gt 0) {
    throw "bootstrap-package.ps1 helper test import failed: bootstrap-package.ps1 has parser errors"
}

function Import-BootstrapHelper {
    param([string]$Name)
    $functionAst = $script:bootstrapAst.Find({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $node.Name -eq $Name
    }, $true)

    if ($null -eq $functionAst) {
        throw "Helper '$Name' not found in bootstrap-package.ps1"
    }
    $definition = $functionAst.Extent.Text -replace "^function\s+$([regex]::Escape($Name))\b", "function script:$Name"
    Invoke-Expression $definition
}

Import-BootstrapHelper -Name "Get-PackageUrlHost"
Import-BootstrapHelper -Name "Resolve-BootstrapApiUrls"
Import-BootstrapHelper -Name "Assert-Sha256"
Import-BootstrapHelper -Name "Remove-FileIfExists"
Import-BootstrapHelper -Name "Assert-PackageSha256Sums"
Import-BootstrapHelper -Name "Get-RemoteBridgeAttestationEvidence"
Import-BootstrapHelper -Name "Invoke-VerifiedPackageInstaller"

Describe "Resolve-BootstrapApiUrls" {
    It "derives test API and mTLS API from a testai package URL" {
        $resolved = Resolve-BootstrapApiUrls `
            -PackageUrl "https://testai.acik.com/artifacts/endpoint-agent/current/EndpointAgent.zip" `
            -ApiUrl "" `
            -AutoEnrollApiUrl "" `
            -ApiUrlExplicit $false `
            -AutoEnrollApiUrlExplicit $false

        $resolved.PackageHost | Should Be "testai.acik.com"
        $resolved.ApiUrl | Should Be "https://testai.acik.com/api/v1/endpoint-agent"
        $resolved.AutoEnrollApiUrl | Should Be "https://mtls.testai.acik.com/api/v1/endpoint-agent"
    }

    It "derives prod API and mTLS API from a prod package URL" {
        $resolved = Resolve-BootstrapApiUrls `
            -PackageUrl "https://ai.acik.com/artifacts/endpoint-agent/current/EndpointAgent.zip" `
            -ApiUrl "" `
            -AutoEnrollApiUrl "" `
            -ApiUrlExplicit $false `
            -AutoEnrollApiUrlExplicit $false

        $resolved.PackageHost | Should Be "ai.acik.com"
        $resolved.ApiUrl | Should Be "https://ai.acik.com/api/v1/endpoint-agent"
        $resolved.AutoEnrollApiUrl | Should Be "https://mtls.ai.acik.com/api/v1/endpoint-agent"
    }

    It "keeps explicit API overrides authoritative" {
        $resolved = Resolve-BootstrapApiUrls `
            -PackageUrl "https://ai.acik.com/artifacts/endpoint-agent/current/EndpointAgent.zip" `
            -ApiUrl "https://override.example/api/v1/endpoint-agent" `
            -AutoEnrollApiUrl "https://override-mtls.example/api/v1/endpoint-agent" `
            -ApiUrlExplicit $true `
            -AutoEnrollApiUrlExplicit $true

        $resolved.ApiUrl | Should Be "https://override.example/api/v1/endpoint-agent"
        $resolved.AutoEnrollApiUrl | Should Be "https://override-mtls.example/api/v1/endpoint-agent"
    }

    It "derives a blank explicit API value rather than passing an empty string" {
        $resolved = Resolve-BootstrapApiUrls `
            -PackageUrl "https://testai.acik.com/artifacts/endpoint-agent/current/EndpointAgent.zip" `
            -ApiUrl " " `
            -AutoEnrollApiUrl " " `
            -ApiUrlExplicit $true `
            -AutoEnrollApiUrlExplicit $true

        $resolved.ApiUrl | Should Be "https://testai.acik.com/api/v1/endpoint-agent"
        $resolved.AutoEnrollApiUrl | Should Be "https://mtls.testai.acik.com/api/v1/endpoint-agent"
    }

    It "rejects package URLs without an absolute host" {
        { Get-PackageUrlHost -Url "EndpointAgent.zip" } |
            Should Throw "-PackageUrl must be an absolute URL with a host."
    }
}

Describe "Bootstrap staging path contract" {
    It "uses machine-wide ProgramData defaults instead of the interactive user's TEMP path" {
        $parameterDefaults = @{}
        foreach ($parameter in $script:bootstrapAst.ParamBlock.Parameters) {
            if ($null -ne $parameter.DefaultValue) {
                $parameterDefaults[$parameter.Name.VariablePath.UserPath] = $parameter.DefaultValue.Extent.Text
            }
        }

        $parameterDefaults["WorkDir"] | Should Match '\$env:ProgramData'
        $parameterDefaults["WorkDir"] | Should Not Match '\$env:TEMP'
        $parameterDefaults["ZipPath"] | Should Match '\$env:ProgramData'
        $parameterDefaults["ZipPath"] | Should Not Match '\$env:TEMP'
    }

    It "treats a missing ZIP below a missing 8.3-like parent as an idempotent no-op" {
        $missingZip = Join-Path (Join-Path $TestDrive "CA35DB~1.SET") "EndpointAgent.zip"

        { Remove-FileIfExists -Path $missingZip } | Should Not Throw
        [System.IO.File]::Exists($missingZip) | Should Be $false
    }

    It "removes an existing stale ZIP before download" {
        $zipDirectory = Join-Path $TestDrive "bootstrap"
        New-Item -ItemType Directory -Force -Path $zipDirectory | Out-Null
        $zipPath = Join-Path $zipDirectory "EndpointAgent.zip"
        Set-Content -LiteralPath $zipPath -Value "stale" -Encoding ascii

        Remove-FileIfExists -Path $zipPath

        [System.IO.File]::Exists($zipPath) | Should Be $false
    }

    It "rejects a blank cleanup path" {
        { Remove-FileIfExists -Path " " } |
            Should Throw "cleanup path must not be blank"
    }
}

Describe "Get-RemoteBridgeAttestationEvidence" {
    BeforeEach {
        $testDirectory = Join-Path $TestDrive "package"
        Remove-Item -LiteralPath $testDirectory -Recurse -Force -ErrorAction SilentlyContinue
        New-Item -ItemType Directory -Force -Path $testDirectory | Out-Null
        $evidencePath = Join-Path $testDirectory "remote-bridge-attestation-evidence.b64"
    }

    It "returns trimmed valid standard base64 without logging the payload" {
        Set-Content -LiteralPath $evidencePath -Value "c2lnbmVkLXByb3ZlbmFuY2U=" -Encoding ascii

        Get-RemoteBridgeAttestationEvidence -Directory $testDirectory |
            Should Be "c2lnbmVkLXByb3ZlbmFuY2U="
    }

    It "rejects a missing evidence file" {
        $thrownMessage = ""
        try {
            Get-RemoteBridgeAttestationEvidence -Directory $testDirectory
        } catch {
            $thrownMessage = $_.Exception.Message
        }
        $thrownMessage | Should Match "^signed remote-bridge attestation evidence missing from package:"
    }

    It "rejects blank evidence" {
        Set-Content -LiteralPath $evidencePath -Value "   " -Encoding ascii

        { Get-RemoteBridgeAttestationEvidence -Directory $testDirectory } |
            Should Throw "signed remote-bridge attestation evidence is blank"
    }

    It "rejects malformed standard base64" {
        Set-Content -LiteralPath $evidencePath -Value "not/base64?" -Encoding ascii

        { Get-RemoteBridgeAttestationEvidence -Directory $testDirectory } |
            Should Throw "signed remote-bridge attestation evidence must be valid standard base64"
    }

    It "rejects embedded whitespace" {
        Set-Content -LiteralPath $evidencePath -Value "c2ln bmVk" -Encoding ascii

        { Get-RemoteBridgeAttestationEvidence -Directory $testDirectory } |
            Should Throw "signed remote-bridge attestation evidence must be single-line standard base64"
    }

    It "rejects evidence above the configured agent limit" {
        Set-Content -LiteralPath $evidencePath -Value ("A" * 17) -Encoding ascii

        { Get-RemoteBridgeAttestationEvidence -Directory $testDirectory -MaxBase64Length 16 } |
            Should Throw "signed remote-bridge attestation evidence exceeds 16 characters"
    }
}

Describe "Managed policy passthrough contract" {
    It "exposes every TPM renewal, remote-bridge and self-update installer policy parameter" {
        $parameterNames = @($script:bootstrapAst.ParamBlock.Parameters | ForEach-Object {
            $_.Name.VariablePath.UserPath
        })
        $required = @(
            "AutoEnrollApiUrl",
            "AutoEnrollCertSubjectSuffix",
            "AutoEnrollCertSANURIPrefix",
            "RemoteBridgeMTLSCertSubjectSuffix",
            "RemoteBridgeMTLSCertSANURIPrefix",
            "RemoteBridgeOperationsEnabled",
            "RemoteBridgePermitBrokerPublicKeyB64",
            "RemoteBridgePermitKeyID",
            "RemoteBridgePilotAutoConsent",
            "RemoteBridgeDeviceKeySessionEnabled",
            "RemoteBridgeViewOnlyEnabled",
            "RemoteBridgeViewOnlyAttendedConsent",
            "RemoteBridgeViewOnlyMaskRectBPS",
            "RemoteBridgeTLSServerName",
            "SelfUpdateEnabled",
            "SelfUpdateAllowedHosts",
            "SelfUpdateSignerThumbprints",
            "SelfUpdateHardMaxBytes",
            "SelfUpdateMaxRedirects",
            "SelfUpdateAutoActivate",
            "SelfUpdateActivationTimeout",
            "SelfUpdateServiceName",
            "SelfUpdateCommandTimeout"
        )

        foreach ($name in $required) {
            $parameterNames -contains $name | Should Be $true
            $needle = '$installArgs["' + $name + '"]'
            $script:bootstrapSource.Contains($needle) | Should Be $true
        }
    }

    It "forwards TPM renewal policy for both token and auto-enroll bootstrap modes" {
        foreach ($name in @(
            "AutoEnrollApiUrl",
            "AutoEnrollCertSubjectSuffix",
            "AutoEnrollCertSANURIPrefix"
        )) {
            $needle = '$installArgs["' + $name + '"]'
            ([regex]::Matches($script:bootstrapSource, [regex]::Escape($needle))).Count |
                Should Be 1
        }

        $tokenBranchEnd = $script:bootstrapSource.IndexOf(
            '$installArgs["EnrollmentToken"] = $token'
        )
        $renewalPolicyStart = $script:bootstrapSource.IndexOf(
            '$installArgs["AutoEnrollApiUrl"] = $AutoEnrollApiUrl'
        )
        $renewalPolicyStart | Should BeGreaterThan $tokenBranchEnd
    }

    It "forwards managed view-only policy into the install argument map" {
        $script:bootstrapSource.Contains('$installArgs["RemoteBridgeDeviceKeySessionEnabled"] = $true') |
            Should Be $true
        $script:bootstrapSource.Contains('$installArgs["RemoteBridgeViewOnlyEnabled"] = $true') |
            Should Be $true
        $script:bootstrapSource.Contains('$installArgs["RemoteBridgeViewOnlyAttendedConsent"] = $true') |
            Should Be $true
        $script:bootstrapSource.Contains('$installArgs["RemoteBridgeViewOnlyMaskRectBPS"] = $RemoteBridgeViewOnlyMaskRectBPS') |
            Should Be $true
    }
}

Describe "Remote bridge attestation evidence forwarding contract (#264)" {
    function script:Test-InRemoteBridgeEnabledBranch {
        param([System.Management.Automation.Language.Ast]$Node)
        $parent = $Node.Parent
        while ($null -ne $parent) {
            if ($parent -is [System.Management.Automation.Language.IfStatementAst] -and
                $parent.Clauses[0].Item1.Extent.Text -eq '$RemoteBridgeEnabled') {
                $branch = $parent.Clauses[0].Item2.Extent
                return ($Node.Extent.StartOffset -ge $branch.StartOffset -and
                    $Node.Extent.EndOffset -le $branch.EndOffset)
            }
            $parent = $parent.Parent
        }
        return $false
    }

    function script:Find-BootstrapCommand {
        param([string]$Name)
        @($script:bootstrapAst.FindAll({
            param($node)
            $node -is [System.Management.Automation.Language.CommandAst] -and
                $node.GetCommandName() -eq $Name
        }, $true))
    }

    function script:Find-EvidenceAssignment {
        param([string]$Left)
        @($script:bootstrapAst.FindAll({
            param($node)
            $node -is [System.Management.Automation.Language.AssignmentStatementAst] -and
                $node.Left.Extent.Text -eq $Left
        }, $true))
    }

    It "requires the evidence and its summary in SHA256SUMS only when remote bridge is enabled" {
        $requiredAdds = @($script:bootstrapAst.FindAll({
            param($node)
            $node -is [System.Management.Automation.Language.AssignmentStatementAst] -and
                $node.Left.Extent.Text -eq '$requiredPackageFiles' -and
                $node.Operator -eq [System.Management.Automation.Language.TokenKind]::PlusEquals
        }, $true))
        $added = @($requiredAdds | ForEach-Object { $_.Right.Extent.Text.Trim('"') })
        $added -contains "remote-bridge-attestation-evidence.b64" | Should Be $true
        $added -contains "remote-bridge-attestation-evidence-summary.json" | Should Be $true
        foreach ($add in $requiredAdds) {
            Test-InRemoteBridgeEnabledBranch -Node $add | Should Be $true
        }

        $hashChecks = @(Find-BootstrapCommand -Name "Assert-PackageSha256Sums")
        $hashChecks.Count | Should Be 1
        $hashChecks[0].Extent.Text.Contains('-RequiredFiles $requiredPackageFiles') | Should Be $true
        foreach ($add in $requiredAdds) {
            $hashChecks[0].Extent.StartOffset | Should BeGreaterThan $add.Extent.EndOffset
        }
    }

    It "reads and validates the evidence only inside the remote-bridge branch, after package hashes are verified" {
        $reads = @(Find-BootstrapCommand -Name "Get-RemoteBridgeAttestationEvidence")
        $reads.Count | Should Be 1
        Test-InRemoteBridgeEnabledBranch -Node $reads[0] | Should Be $true

        $hashCheck = @(Find-BootstrapCommand -Name "Assert-PackageSha256Sums")[0]
        $reads[0].Extent.StartOffset | Should BeGreaterThan $hashCheck.Extent.EndOffset
    }

    It "forwards the validated evidence to install.ps1 exactly once, before the installer runs" {
        $forwards = @(Find-EvidenceAssignment -Left '$installArgs["RemoteBridgeAttestationEvidenceB64"]')
        $forwards.Count | Should Be 1
        $forwards[0].Right.Extent.Text | Should Be '$remoteBridgeAttestationEvidence'
        Test-InRemoteBridgeEnabledBranch -Node $forwards[0] | Should Be $true

        $read = @(Find-EvidenceAssignment -Left '$remoteBridgeAttestationEvidence')
        $read.Count | Should Be 1
        $forwards[0].Extent.StartOffset | Should BeGreaterThan $read[0].Extent.EndOffset

        $installerCalls = @(Find-BootstrapCommand -Name "Invoke-VerifiedPackageInstaller")
        $installerCalls.Count | Should Be 1
        $installerCalls[0].Extent.StartOffset | Should BeGreaterThan $forwards[0].Extent.EndOffset
    }

    It "clears the raw evidence from the session once the installer returns" {
        $installerCall = @(Find-BootstrapCommand -Name "Invoke-VerifiedPackageInstaller")[0]
        $parent = $installerCall.Parent
        while ($null -ne $parent -and -not ($parent -is [System.Management.Automation.Language.TryStatementAst])) {
            $parent = $parent.Parent
        }
        $parent | Should Not BeNullOrEmpty
        $parent.Finally | Should Not BeNullOrEmpty
        $parent.Finally.Extent.Text.Contains('Remove-Variable remoteBridgeAttestationEvidence') | Should Be $true
    }

    It "never writes the raw evidence to the console, a log or a file" {
        $writers = @(
            "Write-Host", "Write-Output", "Write-Verbose", "Write-Warning", "Write-Error",
            "Write-Information", "Write-Debug", "Write-Step", "Out-File", "Add-Content",
            "Set-Content", "Out-Host", "Out-String", "Tee-Object"
        )
        $uses = @($script:bootstrapAst.FindAll({
            param($node)
            $node -is [System.Management.Automation.Language.VariableExpressionAst] -and
                $node.VariablePath.UserPath -eq 'remoteBridgeAttestationEvidence'
        }, $true))
        $uses.Count | Should BeGreaterThan 0
        foreach ($use in $uses) {
            $parent = $use.Parent
            while ($null -ne $parent) {
                if ($parent -is [System.Management.Automation.Language.CommandAst]) {
                    $writers -contains $parent.GetCommandName() | Should Be $false
                }
                if ($parent -is [System.Management.Automation.Language.ExpandableStringExpressionAst]) {
                    throw "raw attestation evidence is interpolated into a string at offset $($use.Extent.StartOffset)"
                }
                $parent = $parent.Parent
            }
        }
    }
}

Describe "Remote bridge attestation evidence forwarding behaviour (#264)" {
    # Runs the real bootstrap-package.ps1 end to end against a synthetic, hash-pinned
    # package whose install.ps1 is a recording fake that declares the REAL install.ps1
    # parameter block. This measures what the installer actually receives, instead of
    # the source text. Test-only adjustments, both outside the forwarding path:
    #   - the package download is mocked to copy the synthetic ZIP (no network);
    #   - the body of Assert-Administrator is emptied in the in-memory copy so the
    #     test also runs unelevated (CI runners are elevated anyway).
    $script:fakeEvidenceBytes = [Text.Encoding]::ASCII.GetBytes("synthetic-cm058-attestation-evidence")
    $script:fakeEvidence = [Convert]::ToBase64String($script:fakeEvidenceBytes)
    $script:fakeBroker = "broker.example.test:443"

    function script:New-FakeInstallerScript {
        param([Parameter(Mandatory)] [string]$Path)
        $installPath = Join-Path $PSScriptRoot "install.ps1"
        $installAst = [System.Management.Automation.Language.Parser]::ParseFile($installPath, [ref]$null, [ref]$null)
        $attributes = ($installAst.ParamBlock.Attributes | ForEach-Object { $_.Extent.Text }) -join "`r`n"
        $body = @'
$record = [ordered]@{}
foreach ($key in $PSBoundParameters.Keys) {
    $value = $PSBoundParameters[$key]
    if ($value -is [System.Management.Automation.SwitchParameter]) { $value = $value.IsPresent }
    $record[$key] = [string]$value
}
Add-Content -LiteralPath $env:CM058_FAKE_INSTALLER_LOG -Value ($record | ConvertTo-Json -Compress) -Encoding UTF8
'@
        Set-Content -LiteralPath $Path -Value ($attributes + "`r`n" + $installAst.ParamBlock.Extent.Text + "`r`n" + $body) -Encoding UTF8
    }

    function script:New-SyntheticPackage {
        param([Parameter(Mandatory)] [string]$Root)
        $content = Join-Path $Root "content"
        New-Item -ItemType Directory -Force -Path $content | Out-Null
        Set-Content -LiteralPath (Join-Path $content "endpoint-agent.exe") -Value "synthetic agent" -Encoding ASCII
        Set-Content -LiteralPath (Join-Path $content "bootstrap-package.ps1") -Value "# synthetic" -Encoding ASCII
        Set-Content -LiteralPath (Join-Path $content "uninstall.ps1") -Value "# synthetic" -Encoding ASCII
        Set-Content -LiteralPath (Join-Path $content "README.md") -Value "synthetic" -Encoding ASCII
        New-FakeInstallerScript -Path (Join-Path $content "install.ps1")
        # Trailing CRLF on purpose: the validated (trimmed) value differs from the raw file text.
        [IO.File]::WriteAllText((Join-Path $content "remote-bridge-attestation-evidence.b64"), $script:fakeEvidence + "`r`n")
        Set-Content -LiteralPath (Join-Path $content "remote-bridge-attestation-evidence-summary.json") -Value '{"synthetic":true}' -Encoding ASCII
        $sums = Get-ChildItem -LiteralPath $content -File | ForEach-Object {
            "{0}  {1}" -f (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant(), $_.Name
        }
        Set-Content -LiteralPath (Join-Path $content "SHA256SUMS") -Value $sums -Encoding ASCII
        $zip = Join-Path $Root "synthetic.zip"
        Compress-Archive -Path (Join-Path $content "*") -DestinationPath $zip -Force
        return $zip
    }

    function script:Invoke-BootstrapWithFakeInstaller {
        param([switch]$RemoteBridge)
        $root = Join-Path $TestDrive ([guid]::NewGuid().ToString("N"))
        New-Item -ItemType Directory -Force -Path $root | Out-Null
        $script:syntheticZip = New-SyntheticPackage -Root $root
        $log = Join-Path $root "installer-calls.jsonl"
        $env:CM058_FAKE_INSTALLER_LOG = $log

        $source = $script:bootstrapSource
        $adminCheck = $script:bootstrapAst.Find({
            param($node)
            $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq "Assert-Administrator"
        }, $true)
        $bodyExtent = $adminCheck.Body.Extent
        $source = $source.Substring(0, $bodyExtent.StartOffset) + "{ }" + $source.Substring($bodyExtent.EndOffset)

        $arguments = @{
            PackageUrl = "https://packages.example.test/EndpointAgent.zip"
            ExpectedZipSha256 = (Get-FileHash -LiteralPath $script:syntheticZip -Algorithm SHA256).Hash.ToLowerInvariant()
            AutoEnroll = $true
            WorkDir = (Join-Path $root "work")
            ZipPath = (Join-Path $root "download\EndpointAgent.zip")
        }
        if ($RemoteBridge) {
            $arguments["RemoteBridgeEnabled"] = $true
            $arguments["RemoteBridgeBrokerAddr"] = $script:fakeBroker
        }
        try {
            $output = & ([scriptblock]::Create($source)) @arguments *>&1 | Out-String
        } finally {
            Remove-Item Env:CM058_FAKE_INSTALLER_LOG -ErrorAction SilentlyContinue
        }
        $calls = @()
        if (Test-Path -LiteralPath $log) {
            $calls = @(Get-Content -LiteralPath $log -Encoding UTF8 | Where-Object { $_.Trim() } | ForEach-Object { $_ | ConvertFrom-Json })
        }
        return [PSCustomObject]@{ Calls = $calls; Output = $output }
    }

    Mock Invoke-WebRequest { Copy-Item -LiteralPath $script:syntheticZip -Destination $OutFile -Force }

    It "passes the validated evidence value to install.ps1 exactly once when remote bridge is enabled" {
        $run = Invoke-BootstrapWithFakeInstaller -RemoteBridge
        $run.Calls.Count | Should Be 1
        $call = $run.Calls[0]
        $call.AutoEnroll | Should Be "True"
        $call.RemoteBridgeEnabled | Should Be "True"
        $call.RemoteBridgeBrokerAddr | Should Be $script:fakeBroker
        $call.RemoteBridgeAttestationEvidenceB64 | Should BeExactly $script:fakeEvidence
    }

    It "does not pass any evidence parameter when remote bridge is disabled, although the package carries the evidence" {
        $run = Invoke-BootstrapWithFakeInstaller
        $run.Calls.Count | Should Be 1
        $call = $run.Calls[0]
        $call.AutoEnroll | Should Be "True"
        $names = @($call.PSObject.Properties | ForEach-Object { $_.Name })
        $names -contains "RemoteBridgeAttestationEvidenceB64" | Should Be $false
        $names -contains "RemoteBridgeEnabled" | Should Be $false
    }

    It "keeps the raw evidence out of the bootstrap console output" {
        $run = Invoke-BootstrapWithFakeInstaller -RemoteBridge
        $run.Calls.Count | Should Be 1
        $run.Output.Contains($script:fakeEvidence) | Should Be $false
    }
}

Describe "Assert-PackageSha256Sums required-file contract" {
    BeforeEach {
        $testDirectory = Join-Path $TestDrive "hash-package"
        Remove-Item -LiteralPath $testDirectory -Recurse -Force -ErrorAction SilentlyContinue
        New-Item -ItemType Directory -Force -Path $testDirectory | Out-Null
        $payloadPath = Join-Path $testDirectory "payload.bin"
        Set-Content -LiteralPath $payloadPath -Value "payload" -Encoding ascii
        $payloadHash = (Get-FileHash -LiteralPath $payloadPath -Algorithm SHA256).Hash.ToLowerInvariant()
        $sumPath = Join-Path $testDirectory "SHA256SUMS"
    }

    It "accepts a required file covered by a valid hash" {
        Set-Content -LiteralPath $sumPath -Value "$payloadHash  payload.bin" -Encoding ascii

        { Assert-PackageSha256Sums -Directory $testDirectory -RequiredFiles @("payload.bin") } |
            Should Not Throw
    }

    It "rejects a required file omitted from SHA256SUMS" {
        Set-Content -LiteralPath $sumPath -Value "$payloadHash  payload.bin" -Encoding ascii

        { Assert-PackageSha256Sums -Directory $testDirectory -RequiredFiles @("attestation.b64") } |
            Should Throw "required package file is not covered by SHA256SUMS: attestation.b64"
    }

    It "rejects duplicate SHA256SUMS entries" {
        @(
            "$payloadHash  payload.bin",
            "$payloadHash  payload.bin"
        ) | Set-Content -LiteralPath $sumPath -Encoding ascii

        { Assert-PackageSha256Sums -Directory $testDirectory } |
            Should Throw "duplicate SHA256SUMS entry: payload.bin"
    }
}

Describe "Verified package installer execution-policy boundary" {
    It "uses only a temporary Process-scope bypass and restores the prior policy" {
        $functionAst = $script:bootstrapAst.Find({
            param($node)
            $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
                $node.Name -eq "Invoke-VerifiedPackageInstaller"
        }, $true)
        $source = $functionAst.Extent.Text

        $source.Contains("Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force") |
            Should Be $true
        $source.Contains("-ExecutionPolicy `$previousProcessPolicy") |
            Should Be $true
        $source.Contains("-Scope CurrentUser") | Should Be $false
        $source.Contains("-Scope LocalMachine") | Should Be $false
    }

    It "refuses to run when a higher-precedence policy prevents Bypass" {
        $source = $script:bootstrapSource

        $source.Contains("if (`$effectivePolicy -ne `"Bypass`")") | Should Be $true
        $source.Contains("Use the signed MSI/GPO deployment path.") | Should Be $true
    }

    It "invokes the policy boundary only after package file hashes are verified" {
        $hashVerificationIndex = $script:bootstrapSource.IndexOf(
            "Assert-PackageSha256Sums -Directory `$WorkDir"
        )
        $installerInvocationIndex = $script:bootstrapSource.LastIndexOf(
            "Invoke-VerifiedPackageInstaller"
        )

        ($hashVerificationIndex -ge 0) | Should Be $true
        ($installerInvocationIndex -gt $hashVerificationIndex) | Should Be $true
    }
}
