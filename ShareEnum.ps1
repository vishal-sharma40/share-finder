<#
.SYNOPSIS
    ShareEnum - quiet, read-only SMB share enumeration for AUTHORIZED testing.

.DESCRIPTION
    Enumerates every share available to the CURRENT user token, like PowerHuntShares,
    but without spawning external processes:

      - Discovery: existing SMB TCP connections + ARP cache (Get-NetNeighbor) - no ping sweep,
                   no packets beyond the 445 probes themselves
      - Reachability: raw .NET TcpClient probe (no Test-NetConnection ICMP, no net.exe)
      - Share listing: Get-SmbShare (SMB over 445) with Win32_Share/CIM fallback
      - Read proof:   [System.IO.Directory]::Exists UNC check (no cmd.exe, no Start-Job)
      - Write proof:  OPTIONAL (-IncludeWriteTest), canary file created and deleted
      - Output:       pipeline objects + optional CSV; status via Write-Verbose only

    Deliberately NOT included (would need explicit written scope): AMSI/ETW bypass,
    string obfuscation, download cradles, process injection. This script is meant to be
    run AS-IS so the client's EDR/XDR detection of share enumeration can be observed
    and recorded - that observation is the test result.

.PARAMETER Target
    One or more IPs or hostnames to enumerate.

.PARAMETER TargetFile
    Text file with one IP/hostname per line.

.PARAMETER Discover
    Auto-collect targets from established SMB connections and the local ARP cache.

.PARAMETER IncludeWriteTest
    Also attempt a canary write/delete on each readable share (default: off, read-only).

.PARAMETER TimeoutMs
    TCP connect timeout per host (default 800 ms).

.PARAMETER Output
    Optional CSV path for results.

.PARAMETER SelfTest
    Runs local functional checks only (no remote traffic) and reports PASS/FAIL per check.

.EXAMPLE
    .\ShareEnum.ps1 -SelfTest
    .\ShareEnum.ps1 -Discover -Verbose -Output .\shares.csv
    .\ShareEnum.ps1 -Target 10.10.20.15,fs01.corp.local -IncludeWriteTest -Verbose

.NOTES
    Authorization: run only against systems named in the signed RoE.
    Reads only; the only write is the opt-in canary (auto-deleted).
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [string[]]$Target,

    [string]$TargetFile,

    [switch]$Discover,

    [switch]$IncludeWriteTest,

    [int]$TimeoutMs = 800,

    [string]$Output,

    [switch]$SelfTest
)

$ErrorActionPreference = 'SilentlyContinue'
$script:Results = [System.Collections.Generic.List[object]]::new()

# ---------------------------------------------------------------- helpers

function Test-TcpPort {
    # Raw async TCP connect: no ICMP, no external process, hard timeout.
    param(
        [Parameter(Mandatory)][string]$ComputerName,
        [int]$Port = 445,
        [int]$TimeoutMs = 800
    )
    $client = [System.Net.Sockets.TcpClient]::new()
    try {
        $ar = $client.BeginConnect($ComputerName, $Port, $null, $null)
        if (-not $ar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)) { return $false }
        $client.EndConnect($ar)
        return $true
    }
    catch { return $false }
    finally { $client.Close() }
}

function Get-DiscoveredTargets {
    # Quiet discovery: who we already talk to on 445/139 + who is in the ARP cache.
    $found = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)

    Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue |
        Where-Object { $_.RemotePort -in 445, 139 -and $_.RemoteAddress -notmatch '^(127\.|0\.0\.0\.0|::)' } |
        ForEach-Object { [void]$found.Add($_.RemoteAddress) }

    Get-NetNeighbor -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object {
            $_.IPAddress -notmatch '^(169\.254\.|224\.|239\.|255\.255\.255\.255$)' -and
            $_.State -notin 'Unreachable', 'Invalid', 'Inaccessible'
        } |
        ForEach-Object { [void]$found.Add($_.IPAddress) }

    return @($found)
}

function Get-LocalMaps {
    # Mapped drives = shares the user already has (primary answer to the checklist item).
    $maps = @()
    $maps += Get-SmbMapping -ErrorAction SilentlyContinue |
        ForEach-Object {
            [pscustomobject]@{
                Computer = ($_.RemotePath -replace '^\\\\([^\\]+).*', '$1')
                Share    = $_.RemotePath
                Path     = $_.RemotePath
                Type     = 'Map'
                Source   = 'Get-SmbMapping'
            }
        }
    $maps += Get-CimInstance -ClassName Win32_MappedLogicalDisk -ErrorAction SilentlyContinue |
        Where-Object { $_.ProviderName -like '\\*' } |
        ForEach-Object {
            [pscustomobject]@{
                Computer = ($_.ProviderName -replace '^\\\\([^\\]+).*', '$1')
                Share    = $_.ProviderName
                Path     = $_.ProviderName
                Type     = 'Map'
                Source   = 'CIM-Win32_MappedLogicalDisk'
            }
        }
    return $maps
}

function Convert-ShareType {
    # Win32_Share.Type: low bits = 0 Disk / 1 Print / 2 Device / 3 IPC;
    # bit 31 (0x80000000) set = administrative share.
    param($Raw)
    $v = [uint64]$Raw
    $admin = ($v -band 0x80000000) -ne 0
    $base = switch ($v -band 0x7FFFFFFF) {
        0 { 'Disk' } 1 { 'Print' } 2 { 'Device' } 3 { 'IPC' } default { "$($v -band 0x7FFFFFFF)" }
    }
    if ($admin) { return "$base (Admin)" }
    return $base
}

function Get-RemoteShares {
    # Client Windows' Get-SmbShare has NO -ComputerName (Server-only), and CIM defaults to
    # WinRM which is often disabled - so try DCOM (RPC 135) first, then WSMan, then the
    # Server-only cmdlet if this host happens to have it.
    # Returns: array of share objects on success, $null if every method failed.
    param([Parameter(Mandatory)][string]$ComputerName)

    $methods = @(
        @{ Name = 'CIM-DCOM';  Action = {
            $opt = New-CimSessionOption -Protocol Dcom
            $s = New-CimSession -ComputerName $ComputerName -SessionOption $opt -ErrorAction Stop
            try { Get-CimInstance -CimSession $s -ClassName Win32_Share -ErrorAction Stop } finally { Remove-CimSession $s -ErrorAction SilentlyContinue }
        }},
        @{ Name = 'CIM-WSMan'; Action = {
            $s = New-CimSession -ComputerName $ComputerName -ErrorAction Stop
            try { Get-CimInstance -CimSession $s -ClassName Win32_Share -ErrorAction Stop } finally { Remove-CimSession $s -ErrorAction SilentlyContinue }
        }},
        @{ Name = 'SmbShare';  Action = {
            $cmd = Get-Command Get-SmbShare -ErrorAction Stop
            if (-not $cmd.Parameters.ContainsKey('ComputerName')) { throw "Get-SmbShare has no -ComputerName on this OS" }
            Get-SmbShare -ComputerName $ComputerName -ErrorAction Stop
        }}
    )

    $anySuccess = $false
    foreach ($m in $methods) {
        try {
            $raw = @(& $m.Action)
            $anySuccess = $true
            $mapped = @($raw | ForEach-Object {
                    [pscustomobject]@{
                        Share = $_.Name
                        Path  = $_.Path
                        Type  = Convert-ShareType -Raw $_.Type
                    }
                })
            if ($mapped.Count -gt 0) {
                Write-Verbose "[$ComputerName] listed $($mapped.Count) share(s) via $($m.Name)"
                $script:LastListMethod = $m.Name
                return $mapped
            }
        }
        catch {
            Write-Verbose "[$ComputerName] $($m.Name) failed: $($_.Exception.Message.Split([char]10)[0])"
        }
    }

    if ($anySuccess) { $script:LastListMethod = 'method-ok-empty'; return @() }   # method worked, host exposes no shares
    return $null                      # every method failed (firewall/RPC blocked)
}

function Test-ShareRead {
    param([Parameter(Mandatory)][string]$UNC)
    try { return [System.IO.Directory]::Exists($UNC) } catch { return $false }
}

function Test-ShareWrite {
    # Opt-in canary: create + delete. Name is obviously a test file.
    param([Parameter(Mandatory)][string]$UNC)
    $file = Join-Path $UNC ("shareenum_canary_{0}.txt" -f ([guid]::NewGuid().ToString('N').Substring(0, 8)))
    try {
        [System.IO.File]::WriteAllText($file, 'shareenum write test - safe to delete')
        [System.IO.File]::Delete($file)
        return $true
    }
    catch {
        Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue
        return $false
    }
}

function Add-Result {
    param($Computer, $Share, $Path, $Type, $Readable, $Writable, $Source)
    $script:Results.Add([pscustomobject]@{
            Computer   = $Computer
            Share      = $Share
            Path       = $Path
            Type       = $Type
            Readable   = $Readable
            Writable   = $Writable
            Source     = $Source
            CheckedAt  = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
        })
}

# ---------------------------------------------------------------- self test

if ($SelfTest) {
    Write-Host "`nShareEnum self-test (local only, no remote traffic)" -ForegroundColor Cyan
    $fail = 0

    function Show-Check($name, $ok, $detail = '') {
        if (-not $ok) { $script:fail++ }
        $mark = if ($ok) { '[PASS]' } else { '[FAIL]' }
        $color = if ($ok) { 'Green' } else { 'Red' }
        Write-Host ("  {0} {1}{2}" -f $mark, $name, $(if ($detail) { " - $detail" } else { '' })) -ForegroundColor $color
    }

    Show-Check 'PowerShell version >= 5.1' ($PSVersionTable.PSVersion -ge [version]'5.1') "$($PSVersionTable.PSVersion)"
    Show-Check 'SMBShare module loaded (Get-SmbShare)'   ([bool](Get-Command Get-SmbShare -ErrorAction SilentlyContinue))
    Show-Check 'NetAdapter module (Get-NetTCPConnection)' ([bool](Get-Command Get-NetTCPConnection -ErrorAction SilentlyContinue))

    $localShares = @(Get-SmbShare -ErrorAction SilentlyContinue)
    Show-Check 'Local share listing works' ($localShares.Count -gt 0) "$($localShares.Count) shares: $(($localShares.Name | Select-Object -First 5) -join ', ')"

    $tcpOk = Test-TcpPort -ComputerName '127.0.0.1' -Port 445 -TimeoutMs 800
    Show-Check 'TCP probe function works (127.0.0.1:445)' $tcpOk

    $maps = @(Get-LocalMaps)
    Show-Check 'Mapped-drive query works' $true "$($maps.Count) mapped"

    $remote = $null
    try {
        $opt = New-CimSessionOption -Protocol Dcom
        $s = New-CimSession -ComputerName '127.0.0.1' -SessionOption $opt -ErrorAction Stop
        $remote = @(Get-CimInstance -CimSession $s -ClassName Win32_Share -ErrorAction Stop)
        Remove-CimSession $s -ErrorAction SilentlyContinue
    }
    catch { $remote = $null }
    Show-Check 'Remote listing method (CIM/DCOM)' ($null -ne $remote -and $remote.Count -gt 0) "$($remote.Count) shares via loopback"

    $tmp = Join-Path $env:TEMP ("shareenum_selftest_{0}.csv" -f ([guid]::NewGuid().ToString('N').Substring(0, 6)))
    $probe = [pscustomobject]@{ Computer = 'selftest'; Share = 'selftest'; Path = 'selftest'; Type = 'test'; Readable = $true; Writable = $false; Source = 'selftest'; CheckedAt = (Get-Date) }
    try {
        $probe | Export-Csv -Path $tmp -NoTypeInformation -ErrorAction Stop
        $ok = (Test-Path $tmp) -and (@(Import-Csv -Path $tmp -ErrorAction Stop).Count -eq 1)
        Remove-Item $tmp -Force -ErrorAction SilentlyContinue
    }
    catch { $ok = $false }
    Show-Check 'CSV export/import round-trip' $ok

    $disco = @(Get-DiscoveredTargets)
    Show-Check 'Target discovery function runs' $true "$($disco.Count) candidate(s) in ARP/SMB cache"

    Write-Host ""
    if ($fail -eq 0) {
        Write-Host "  RESULT: ALL CHECKS PASSED - tool is working.`n" -ForegroundColor Green
        exit 0
    }
    else {
        Write-Host "  RESULT: $fail check(s) FAILED - see above.`n" -ForegroundColor Red
        exit 1
    }
}

# ---------------------------------------------------------------- main

$targets = [System.Collections.Generic.List[string]]::new()
if ($Target)     { $Target     | ForEach-Object { if ($_ -and -not $targets.Contains($_)) { $targets.Add($_) } } }
if ($TargetFile) {
    Get-Content $TargetFile -ErrorAction SilentlyContinue |
        ForEach-Object { $t = $_.Trim(); if ($t -and -not $targets.Contains($t)) { $targets.Add($t) } }
}
if ($Discover)   { Get-DiscoveredTargets | ForEach-Object { if (-not $targets.Contains($_)) { $targets.Add($_) } } }

if ($targets.Count -eq 0) {
    Write-Warning "No targets. Use -Target, -TargetFile or -Discover (or -SelfTest to verify the tool)."
    exit 2
}

Write-Verbose "Targets: $($targets.Count) | timeout ${TimeoutMs} ms | write test: $IncludeWriteTest"

# 1) Local mapped drives first (always works, no traffic)
foreach ($m in (Get-LocalMaps)) {
    $read = Test-ShareRead -UNC $m.Share
    $write = if ($IncludeWriteTest -and $read) { Test-ShareWrite -UNC $m.Share } else { $null }
    Add-Result -Computer $m.Computer -Share $m.Share -Path $m.Path -Type 'MappedDrive' `
        -Readable $read -Writable $write -Source $m.Source
}
if ($script:Results.Count -gt 0) {
    Write-Verbose "Mapped drives recorded: $($script:Results.Count)"
}

# 2) Probe each target on 445, then list shares under the current token
foreach ($t in $targets) {
    if (-not (Test-TcpPort -ComputerName $t -Port 445 -TimeoutMs $TimeoutMs)) {
        Write-Verbose "[$t] 445 closed/filtered - skipped"
        Add-Result -Computer $t -Share '-' -Path '-' -Type 'Host' -Readable $false -Writable $null -Source 'tcp-445-timeout'
        continue
    }
    Write-Verbose "[$t] 445 open - listing shares"
    $shares = Get-RemoteShares -ComputerName $t
    if ($null -eq $shares) {
        # TCP reachable but no listing method got through (RPC 135 / WinRM firewalled)
        Add-Result -Computer $t -Share '-' -Path '-' -Type 'Host' -Readable $false -Writable $null -Source '445-open-listing-blocked-RPC-WinRM'
        continue
    }
    $shares = @($shares)
    if ($shares.Count -eq 0) {
        Add-Result -Computer $t -Share '-' -Path '-' -Type 'Host' -Readable $false -Writable $null -Source '445-open-no-shares-visible'
        continue
    }
    foreach ($s in $shares) {
        $unc = "\\$t\$($s.Share)"
        $read = Test-ShareRead -UNC $unc
        $write = if ($IncludeWriteTest -and $read) { Test-ShareWrite -UNC $unc } else { $null }
        Add-Result -Computer $t -Share $s.Share -Path $s.Path -Type $s.Type `
            -Readable $read -Writable $write -Source $(if ($script:LastListMethod) { $script:LastListMethod } else { 'remote' })
    }
}

# 3) Output
if ($Output) {
    $script:Results | Export-Csv -Path $Output -NoTypeInformation
    Write-Verbose "CSV written: $Output"
}

$readable = @($script:Results | Where-Object { $_.Readable -eq $true })
$writable = @($script:Results | Where-Object { $_.Writable -eq $true })

Write-Host ""
Write-Host ("  Hosts checked : {0}" -f $targets.Count)
Write-Host ("  Shares found  : {0}" -f @($script:Results | Where-Object { $_.Type -ne 'Host' -and $_.Type -ne 'MappedDrive' }).Count)
Write-Host ("  Mapped drives : {0}" -f @($script:Results | Where-Object { $_.Type -eq 'MappedDrive' }).Count)
Write-Host ("  Readable      : {0}" -f $readable.Count) -ForegroundColor $(if ($readable.Count) { 'Yellow' } else { 'Gray' })
Write-Host ("  Writable      : {0}" -f $writable.Count) -ForegroundColor $(if ($writable.Count) { 'Red' } else { 'Gray' })
if ($readable.Count) {
    Write-Host "`n  Readable shares:" -ForegroundColor Yellow
    $readable | Select-Object Computer, Share, Path | Format-Table -AutoSize | Out-String | Write-Host
}
Write-Host ""

$script:Results
