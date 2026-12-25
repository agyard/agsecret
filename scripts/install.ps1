$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {
}

function Test-Truthy {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) {
        return $false
    }
    switch ($Value.Trim().ToLowerInvariant()) {
        '1'    { return $true }
        'true' { return $true }
        'yes'  { return $true }
        default { return $false }
    }
}

function Get-TargetArch {
    $arch = ''
    try {
        $arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
    } catch {
        $arch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
    }
    switch ($arch.ToUpperInvariant()) {
        'X64'   { return 'amd64' }
        'AMD64' { return 'amd64' }
        'ARM64' { return 'arm64' }
        default { throw "Unsupported Windows architecture: $arch (only windows/amd64 and windows/arm64 are available)." }
    }
}

function Resolve-LatestTag {
    param([string]$Repo)
    $latestUrl = "https://github.com/$Repo/releases/latest"
    $location = ''
    try {
        $req = [System.Net.HttpWebRequest]::Create($latestUrl)
        $req.Method = 'HEAD'
        $req.AllowAutoRedirect = $false
        $req.UserAgent = 'agsecret-installer'
        $req.Timeout = 30000
        try {
            $resp = $req.GetResponse()
            $location = $resp.Headers['Location']
            $resp.Close()
        } catch [System.Net.WebException] {
            if ($_.Exception.Response) {
                $location = $_.Exception.Response.Headers['Location']
                $_.Exception.Response.Close()
            }
        }
    } catch {
    }

    if ($location -and $location -match '/releases/tag/([^/?#]+)') {
        return $Matches[1]
    }

    $apiUrl = "https://api.github.com/repos/$Repo/releases/latest"
    $release = Invoke-RestMethod -Uri $apiUrl -Headers @{ 'User-Agent' = 'agsecret-installer' }
    if (-not $release.tag_name) {
        throw "Could not determine latest release tag from $latestUrl"
    }
    return [string]$release.tag_name
}

function Normalize-PathEntry {
    param([string]$Entry)
    if ([string]::IsNullOrWhiteSpace($Entry)) {
        return ''
    }
    $expanded = [Environment]::ExpandEnvironmentVariables($Entry.Trim().Trim('"'))
    try {
        $expanded = [IO.Path]::GetFullPath($expanded)
    } catch {
    }
    return $expanded.TrimEnd('\', '/').ToLowerInvariant()
}

function Test-PathListContains {
    param(
        [string]$PathValue,
        [string]$TargetDir
    )
    if ([string]::IsNullOrWhiteSpace($PathValue)) {
        return $false
    }
    $want = Normalize-PathEntry $TargetDir
    foreach ($entry in ($PathValue -split ';')) {
        if ((Normalize-PathEntry $entry) -eq $want) {
            return $true
        }
    }
    return $false
}

function Test-Interactive {
    if (-not [Environment]::UserInteractive) {
        return $false
    }
    try {
        if ([Console]::IsInputRedirected) {
            return $false
        }
    } catch {
        return $false
    }
    return $true
}

function Broadcast-EnvironmentChange {
    try {
        if (-not ('AgsecretWin32Native.EnvBroadcast' -as [type])) {
            Add-Type -Namespace AgsecretWin32Native -Name EnvBroadcast -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("user32.dll", SetLastError = true, CharSet = System.Runtime.InteropServices.CharSet.Auto)]
public static extern System.IntPtr SendMessageTimeout(
    System.IntPtr hWnd,
    uint Msg,
    System.UIntPtr wParam,
    string lParam,
    uint fuFlags,
    uint uTimeout,
    out System.UIntPtr lpdwResult);
'@
        }
        $result = [System.UIntPtr]::Zero
        [void][AgsecretWin32Native.EnvBroadcast]::SendMessageTimeout(
            [IntPtr]0xffff,
            0x001A,
            [UIntPtr]::Zero,
            'Environment',
            0x0002,
            5000,
            [ref]$result
        )
    } catch {
    }
}

function Add-ToUserPath {
    param([string]$Dir)
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
    if (-not $key) {
        throw 'Could not open HKCU\Environment registry key.'
    }
    try {
        $rawPath = ''
        $kind = [Microsoft.Win32.RegistryValueKind]::ExpandString
        $existing = $key.GetValue('Path', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        if ($null -ne $existing) {
            $rawPath = [string]$existing
            $kind = $key.GetValueKind('Path')
        }
        if (Test-PathListContains -PathValue $rawPath -TargetDir $Dir) {
            return
        }
        $trimmed = $rawPath.TrimEnd(';')
        if ([string]::IsNullOrWhiteSpace($trimmed)) {
            $newPath = $Dir
        } else {
            $newPath = "$trimmed;$Dir"
        }
        $key.SetValue('Path', $newPath, $kind)
    } finally {
        $key.Close()
    }
    Broadcast-EnvironmentChange
}

function Install-Agsecret {
    $repo = if ($env:AGSECRET_REPO) { $env:AGSECRET_REPO } else { 'agyard/agsecret' }
    $version = if ($env:AGSECRET_VERSION) { $env:AGSECRET_VERSION } else { 'latest' }
    $installDir = if ($env:AGSECRET_INSTALL_DIR) { $env:AGSECRET_INSTALL_DIR } else { Join-Path $HOME '.local\bin' }
    if ($installDir -eq '~') {
        $installDir = $HOME
    } elseif ($installDir.StartsWith('~/') -or $installDir.StartsWith('~\')) {
        $installDir = Join-Path $HOME $installDir.Substring(2)
    }
    $installDir = [IO.Path]::GetFullPath($installDir)
    $noModifyPath = Test-Truthy $env:AGSECRET_NO_MODIFY_PATH

    $arch = Get-TargetArch
    if ($version -eq 'latest') {
        $tag = Resolve-LatestTag -Repo $repo
    } elseif ($version.StartsWith('v')) {
        $tag = $version
    } else {
        $tag = "v$version"
    }
    $ver = $tag.TrimStart('v')

    $archive = "agsecret_${ver}_windows_${arch}.zip"
    $baseUrl = "https://github.com/$repo/releases/download/$tag"

    $tmpDir = Join-Path ([IO.Path]::GetTempPath()) ("agsecret-install-" + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null

    try {
        Write-Host "Downloading agsecret $tag (windows/$arch)..."
        $archivePath = Join-Path $tmpDir $archive
        $checksumsPath = Join-Path $tmpDir 'checksums.txt'

        Invoke-WebRequest -Uri "$baseUrl/$archive" -OutFile $archivePath -UseBasicParsing
        Invoke-WebRequest -Uri "$baseUrl/checksums.txt" -OutFile $checksumsPath -UseBasicParsing

        $expectedHash = ''
        foreach ($line in (Get-Content -Path $checksumsPath)) {
            if ($line -match '^([0-9a-fA-F]{64})\s+(.+)$') {
                if ($Matches[2].Trim().TrimStart('*') -eq $archive) {
                    $expectedHash = $Matches[1].ToLowerInvariant()
                    break
                }
            }
        }
        if (-not $expectedHash) {
            throw "Checksum entry not found for $archive"
        }

        $actualHash = (Get-FileHash -Path $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualHash -ne $expectedHash) {
            throw "Checksum mismatch for ${archive}: expected $expectedHash, got $actualHash"
        }

        $extractDir = Join-Path $tmpDir 'extract'
        Expand-Archive -Path $archivePath -DestinationPath $extractDir -Force

        $srcExe = Join-Path $extractDir 'agsecret.exe'
        if (-not (Test-Path -LiteralPath $srcExe)) {
            throw 'Archive did not contain agsecret.exe'
        }

        New-Item -ItemType Directory -Path $installDir -Force | Out-Null
        $destExe = Join-Path $installDir 'agsecret.exe'
        $oldExe = Join-Path $installDir 'agsecret.exe.old'
        if (Test-Path -LiteralPath $oldExe) {
            try { Remove-Item -LiteralPath $oldExe -Force } catch {}
        }

        $stagedExe = Join-Path $installDir ('.agsecret.tmp.' + [Guid]::NewGuid().ToString('N') + '.exe')
        Copy-Item -LiteralPath $srcExe -Destination $stagedExe -Force
        try {
            Move-Item -LiteralPath $stagedExe -Destination $destExe -Force
        } catch {
            if (Test-Path -LiteralPath $stagedExe) {
                try { Remove-Item -LiteralPath $stagedExe -Force } catch {}
            }
            throw "Failed to replace $destExe (close any running agsecret.exe process and retry): $($_.Exception.Message)"
        }

        $installedVer = ''
        try {
            $installedVer = (& $destExe --version | Select-Object -First 1).Trim()
        } catch {
            $installedVer = "agsecret $tag"
        }
        Write-Host "Installed $installedVer to $destExe"
    } finally {
        if (Test-Path -LiteralPath $tmpDir) {
            Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    $userPath = ''
    $envKey = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $false)
    if ($envKey) {
        try {
            $raw = $envKey.GetValue('Path', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            if ($null -ne $raw) {
                $userPath = [string]$raw
            }
        } finally {
            $envKey.Close()
        }
    }

    $inUserPath = Test-PathListContains -PathValue $userPath -TargetDir $installDir
    $inSessionPath = Test-PathListContains -PathValue $env:Path -TargetDir $installDir

    if ($inUserPath -or $inSessionPath) {
        if (-not $inSessionPath) {
            $env:Path = "$installDir;$env:Path"
        }
        return
    }

    if ($noModifyPath -or -not (Test-Interactive)) {
        Write-Host ''
        Write-Host "$installDir is not in your User PATH."
        Write-Host "Add it to your User PATH to run 'agsecret' from any terminal."
        return
    }

    Write-Host ''
    Write-Host "$installDir is not in your User PATH."
    $answer = Read-Host 'Add it to your User PATH? [Y/n]'
    if ([string]::IsNullOrWhiteSpace($answer) -or $answer.Trim() -match '^(y|yes)$') {
        Add-ToUserPath -Dir $installDir
        $env:Path = "$installDir;$env:Path"
        Write-Host "Added $installDir to your User PATH (and enabled it in this session)."
    } else {
        Write-Host "Skipped PATH update. Add $installDir to your User PATH to run 'agsecret' directly."
    }
}

Install-Agsecret
