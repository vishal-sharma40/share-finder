<#
.SYNOPSIS
    ShareHunt - PowerHuntShares-style SMB share auditor for AUTHORIZED testing.

.DESCRIPTION
    Mimics NetSPI PowerHuntShares (https://github.com/NetSPI/PowerHuntShares) core flow:

      1. DISCOVER  - AD computers via LDAP (.NET DirectorySearcher, no process),
                     or ARP/SMB-cache fallback, or -Target / -HostFile
      2. FILTER    - TCP 445 reachable (raw TcpClient; deliberately no ping sweep)
      3. COLLECT   - SMB shares per host (CIM/DCOM -> CIM/WSMan -> Get-SmbShare)
      4. ACLs      - share ACLs via Win32_LogicalShareSecuritySetting.GetSecurityDescriptor
      5. ANALYZE   - excessive privileges (Everyone / Authenticated Users / BUILTIN\Users /
                     Domain Users / Domain Computers ...), high-risk share names
                     (wwwroot, inetpub, c$, admin$), non-default shares, top names,
                     "modified in last 90 days", read/write effective access
      6. ENUMERATE - directory listings to -Depth, file count/size, interesting files
                     (filename patterns only - NO content parsing)
      7. REPORT    - CSV detail files + self-contained HTML summary report

    Differences from PowerHuntShares (deliberate):
      - No ping sweep (TCP 445 probe only - quieter and faster)
      - No file-content/secret parsing (filename patterns only)
      - No child processes ever (runspaces, not Start-Job / net.exe / wmic.exe)
      - Runs under the current user token; -Credential applies to CIM collection only
        (for full alternate-credential runs use: runas /netonly /user:domain\user PowerShell)

.PARAMETER Target
    Single host, array of hosts, or CIDR-free list. Example: -Target fs01,10.10.20.15

.PARAMETER HostFile
    Text file with one host per line.

.PARAMETER Discover
    Discover targets: AD LDAP if domain-joined, otherwise ARP/SMB cache.

.PARAMETER Threads
    Parallel runspaces (default 20, max 100).

.PARAMETER RunspaceTimeoutSeconds
    Per-host timeout (default 45).

.PARAMETER Depth
    Directory recursion depth (default 2, PowerHuntShares uses 3).

.PARAMETER NoDirectoryEnum
    Skip directory/file enumeration (shares + ACLs only - faster, quieter).

.PARAMETER OutputDirectory
    Where reports go. Default: .\ShareHunt-<timestamp>

.PARAMETER ExcludedShares
    Shares skipped for ACL/dir tests (default: print$, prnproc$, printer, netlogon, sysvol).

.PARAMETER HighRiskShares
    Share names flagged high risk (default: wwwroot, inetpub, c$, admin$).

.PARAMETER ExcessiveGroups
    Trustees whose read/write ACE counts as excessive (default: Everyone,
    Authenticated Users, BUILTIN\Users, Users, Domain Users, Domain Computers).

.PARAMETER InterestingFilePatterns
    Wildcards for interesting files (default: *.kdbx, *.pfx, *.pem, id_rsa*,
    web.config, unattend.xml, *password*, *.sql, *.bak, ntds.dit, *.rdp, ...)

.PARAMETER Credential
    Optional PSCredential for CIM collection (share listing + ACLs only).

.PARAMETER SelfTest
    Local functional checks only - no network traffic.

.EXAMPLE
    .\ShareHunt.ps1 -SelfTest
    .\ShareHunt.ps1 -Discover -Threads 20
    .\ShareHunt.ps1 -Target 10.10.20.15,fs01.corp.local -Depth 3

.NOTES
    Authorization: only against systems named in the signed RoE.
    Read-only: the only writes are report files in -OutputDirectory.
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [string[]]$Target,

    [string]$HostFile,

    [switch]$Discover,

    [ValidateRange(1, 100)]
    [int]$Threads = 20,

    [int]$RunspaceTimeoutSeconds = 45,

    [ValidateRange(0, 10)]
    [int]$Depth = 2,

    [switch]$NoDirectoryEnum,

    [string]$OutputDirectory,

    [string[]]$ExcludedShares = @('print$', 'prnproc$', 'printer', 'netlogon', 'sysvol'),

    [string[]]$HighRiskShares = @('wwwroot', 'inetpub', 'c$', 'admin$'),

    [string[]]$ExcessiveGroups = @('Everyone', 'Authenticated Users', 'BUILTIN\Users', 'Users', 'Domain Users', 'Domain Computers'),

    [string[]]$InterestingFilePatterns = @(
        '*.kdbx', '*.pfx', '*.p12', '*.pem', '*.key', 'id_rsa*', '*.rdp',
        'web.config', 'appsettings*.json', 'unattend.xml', 'autounattend.xml',
        '*password*', '*credential*', '*.sql', '*.bak', 'ntds.dit', '*.pst', '*.kdb'
    ),

    [pscredential]$Credential,

    [switch]$SelfTest
)

# ======================================================================
# USAGE - copy-paste ready commands for this tool
# ----------------------------------------------------------------------
# 0) First run in a new PowerShell session:
#      Set-ExecutionPolicy -Scope Process Bypass
#
# 1) Verify the tool works (local checks only, ZERO network traffic):
#      .\ShareHunt.ps1 -SelfTest
#
# 2) Full audit with automatic AD discovery (the PowerHuntShares-style run):
#      .\ShareHunt.ps1 -Discover -Threads 20 -Depth 2
#
# 3) Explicit target list (single host or several):
#      .\ShareHunt.ps1 -Target fs01.corp.local,10.10.20.15,10.10.20.30
#
# 4) Targets from a file (one host per line):
#      .\ShareHunt.ps1 -HostFile .\hosts.txt -Threads 50
#
# 5) Fast mode - shares + ACLs only, skip directory/file enumeration:
#      .\ShareHunt.ps1 -Discover -NoDirectoryEnum
#
# 6) Custom output folder + deeper directory walk (PowerHuntShares uses depth 3):
#      .\ShareHunt.ps1 -Discover -Depth 3 -OutputDirectory C:\Engagement\ShareAudit
#
# 7) Alternate credentials for CIM collection (share listing + ACLs only):
#      .\ShareHunt.ps1 -Discover -Credential (Get-Credential)
#    For a FULL alternate-credential run (including file access), start the
#    shell itself with alternate credentials first:
#      runas /netonly /user:corp\user PowerShell.exe
#
# 8) Run from CMD or another shell:
#      powershell -NoProfile -ExecutionPolicy Bypass -File .\ShareHunt.ps1 -SelfTest
#      powershell -NoProfile -ExecutionPolicy Bypass -File .\ShareHunt.ps1 -Discover -Threads 20
#
# 9) Custom analysis rules:
#      .\ShareHunt.ps1 -Discover -ExcessiveGroups 'Everyone','Contractors' `
#                      -HighRiskShares 'backup','finance','wwwroot' `
#                      -InterestingFilePatterns '*.kdbx','*vpn*','*.ovpn'
#
# 10) Exclude hosts you must not touch + shorter per-host timeout:
#      .\ShareHunt.ps1 -HostFile .\hosts.txt -RunspaceTimeoutSeconds 20
#
# LIVE PROGRESS (shown while hosts are being probed):
#      - Progress bar via Write-Progress (Activity: "ShareHunt - probing TCP 445 ...")
#      - Milestone status lines, roughly every 5% of hosts:
#          [x]/[total] hosts done | [n] reachable | [n] shares | [n] in-flight |
#          elapsed hh:mm:ss | ETA hh:mm:ss
#
# OUTPUTS (written into -OutputDirectory, default .\ShareHunt-<timestamp>):
#      Hosts.csv            - per-host reachability / ACL status
#      Shares.csv           - share inventory + file counts + sizes + timelines
#      ShareACLs.csv        - every share ACE with trust + access rights
#      InterestingFiles.csv - files matching the interesting-name patterns
#      ShareHuntReport.html - self-contained summary report (dashboard + tables)
#
# HELP (comment-based help shipped at the top of this file):
#      Get-Help .\ShareHunt.ps1 -Examples
#      Get-Help .\ShareHunt.ps1 -Detailed
# ======================================================================

$ErrorActionPreference = 'SilentlyContinue'
$script:StartTime = Get-Date

function Write-Banner {
    param([string]$Text, [ConsoleColor]$Color = 'Cyan')
    Write-Host ("`n{0}`n{1}`n{0}" -f ('=' * 63), $Text) -ForegroundColor $Color
}
function Write-Log {
    param([string]$Text, [ConsoleColor]$Color = 'Gray')
    Write-Host ("[*][{0}] {1}" -f (Get-Date -Format 'MM/dd/yyyy HH:mm'), $Text) -ForegroundColor $Color
}

# ======================================================================
# $CommonCode - single source of truth for helper functions. Dot-sourced
# into this scope for sequential use, and embedded verbatim into the
# per-host worker scriptblock for runspace execution.
# ======================================================================
$CommonCode = @'
function Test-TcpPort {
    param([string]$ComputerName, [int]$Port = 445, [int]$TimeoutMs = 800)
    $client = [System.Net.Sockets.TcpClient]::new()
    try {
        $ar = $client.BeginConnect($ComputerName, $Port, $null, $null)
        if (-not $ar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)) { return $false }
        $client.EndConnect($ar); return $true
    }
    catch { return $false }
    finally { $client.Close() }
}

function Convert-ShareType {
    param($Raw)
    $v = [uint64]$Raw
    $admin = ($v -band 0x80000000) -ne 0
    $base = switch ($v -band 0x7FFFFFFF) {
        0 { 'Disk' } 1 { 'Print' } 2 { 'Device' } 3 { 'IPC' }
        default { "$($v -band 0x7FFFFFFF)" }
    }
    if ($admin) { return "$base (Admin)" }
    return $base
}

function ConvertTo-AccessFlags {
    # Heuristic classification of a share-ACL AccessMask.
    param([uint64]$Mask)
    $full  = (($Mask -band 0x1F01FF) -eq 0x1F01FF) -or (($Mask -band 0x10000000) -ne 0)
    $read  = (($Mask -band 0x1) -ne 0) -or (($Mask -band 0x80000000) -ne 0) -or (($Mask -band 0x20000) -ne 0)
    $write = (($Mask -band 0x2) -ne 0) -or (($Mask -band 0x4) -ne 0) -or (($Mask -band 0x40000000) -ne 0)
    $access = if ($full) { 'Full' } elseif ($write -and $read) { 'Read,Write' }
              elseif ($write) { 'Write' } elseif ($read) { 'Read' } else { 'Other' }
    return $access
}

function Test-ExcessiveTrustee {
    param([string]$Trustee, [string[]]$Groups)
    if (-not $Trustee) { return $false }
    foreach ($g in $Groups) {
        if ($Trustee -eq $g -or $Trustee -like "*\$g") { return $true }
    }
    return $false
}

function Test-InterestingFile {
    param([string]$FileName, [string[]]$Patterns)
    foreach ($p in $Patterns) { if ($FileName -like $p) { return $true } }
    return $false
}

function New-RemoteCimSession {
    param([string]$ComputerName, [pscredential]$Credential)
    $opt = New-CimSessionOption -Protocol Dcom
    if ($Credential) { return New-CimSession -ComputerName $ComputerName -SessionOption $opt -Credential $Credential -ErrorAction Stop }
    return New-CimSession -ComputerName $ComputerName -SessionOption $opt -ErrorAction Stop
}

function Get-RemoteShareList {
    # Returns array of share objects, or $null if every method failed.
    param([string]$ComputerName, [pscredential]$Credential)

    $methods = @(
        @{ Name = 'CIM-DCOM'; Action = {
            $s = New-RemoteCimSession -ComputerName $ComputerName -Credential $Credential
            try { Get-CimInstance -CimSession $s -ClassName Win32_Share -ErrorAction Stop }
            finally { Remove-CimSession $s -ErrorAction SilentlyContinue }
        }},
        @{ Name = 'CIM-WSMan'; Action = {
            $s = if ($Credential) { New-CimSession -ComputerName $ComputerName -Credential $Credential -ErrorAction Stop }
                 else { New-CimSession -ComputerName $ComputerName -ErrorAction Stop }
            try { Get-CimInstance -CimSession $s -ClassName Win32_Share -ErrorAction Stop }
            finally { Remove-CimSession $s -ErrorAction SilentlyContinue }
        }},
        @{ Name = 'SmbShare'; Action = {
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
                    [pscustomobject]@{ Share = $_.Name; Path = $_.Path; Type = Convert-ShareType -Raw $_.Type; Method = $m.Name }
                })
            if ($mapped.Count -gt 0) { return $mapped }
        }
        catch { }
    }
    if ($anySuccess) { return @() }
    return $null
}

function Get-RemoteShareAcls {
    # Share ACLs via Get-SmbShareAccess over a CIM session (works on client Windows,
    # unlike Win32_LogicalShareSecuritySetting which has no instances on many builds).
    # Returns: [pscustomobject]@{ Aces; Status = ok|partial|denied|skipped; Error }
    param([string]$ComputerName, [string[]]$ShareNames, [pscredential]$Credential)

    $result = [pscustomobject]@{ Aces = @(); Status = 'skipped'; Error = $null }
    if (-not $ShareNames -or $ShareNames.Count -eq 0) { return $result }

    $s = $null
    try { $s = New-RemoteCimSession -ComputerName $ComputerName -Credential $Credential }
    catch { $result.Status = 'denied'; $result.Error = $_.Exception.Message; return $result }

    $ok = 0; $fail = 0; $aces = @()
    foreach ($name in $ShareNames) {
        try {
            $rows = @(Get-SmbShareAccess -Name $name -CimSession $s -ErrorAction Stop)
            $ok++
            foreach ($r in $rows) {
                $access = switch ("$($r.AccessRight)") {
                    'Full'  { 'Full' }
                    'Change' { 'Read,Write' }
                    'Read'  { 'Read' }
                    default { "$($r.AccessRight)" }
                }
                $aces += [pscustomobject]@{
                    Share      = $name
                    Trustee    = $r.AccountName
                    Access     = $access
                    AccessMask = $null    # not exposed by Get-SmbShareAccess
                    AceType    = if ("$($r.AccessControlType)" -eq 'Allow') { 0 } else { 1 }  # 0=allow 1=deny
                }
            }
        }
        catch { $fail++ }
    }
    Remove-CimSession $s -ErrorAction SilentlyContinue

    $result.Aces = $aces
    $result.Status = if ($ok -gt 0 -and $fail -eq 0) { 'ok' }
                     elseif ($ok -gt 0) { 'partial' }
                     else { 'denied' }
    if ($fail -gt 0) { $result.Error = "$fail/$($ShareNames.Count) share ACL(s) not readable" }
    return $result
}

function Get-ShareDirectoryInfo {
    # Directory stats + interesting files for one UNC share. Read-only.
    param([string]$UNC, [int]$Depth, [string[]]$Patterns, [int]$MaxFiles)

    $info = [pscustomobject]@{
        Enumerated = $false; FileCount = 0; DirCount = 0; SizeBytes = 0
        RootModified = $null; RecentModified = $false; Truncated = $false
        Interesting = @(); Error = $null
    }
    try {
        $root = Get-Item -LiteralPath $UNC -Force -ErrorAction Stop
        $info.RootModified = $root.LastWriteTime
        if ($root.LastWriteTime -gt (Get-Date).AddDays(-90)) { $info.RecentModified = $true }

        $items = @(Get-ChildItem -LiteralPath $UNC -Force -Recurse -Depth $Depth -ErrorAction SilentlyContinue)
        $files = @($items | Where-Object { -not $_.PSIsContainer })
        $dirs  = @($items | Where-Object { $_.PSIsContainer })
        if ($files.Count -gt $MaxFiles) { $files = $files[0..($MaxFiles - 1)]; $info.Truncated = $true }

        $info.Enumerated = $true
        $info.FileCount = $files.Count
        $info.DirCount = $dirs.Count
        $info.SizeBytes = [int64](($files | Measure-Object -Property Length -Sum).Sum)
        $info.Interesting = @($files | Where-Object { Test-InterestingFile -FileName $_.Name -Patterns $Patterns } |
            Select-Object -First 100 | ForEach-Object {
                [pscustomobject]@{ Path = $_.FullName; Length = $_.Length; LastWriteTime = $_.LastWriteTime }
            })
    }
    catch { $info.Error = $_.Exception.Message }
    return $info
}
'@

# Dot-source helpers into this scope (sequential use + SelfTest)
. ([scriptblock]::Create($CommonCode))

# ======================================================================
# Target acquisition
# ======================================================================
function Get-AdComputers {
    # Pure .NET LDAP query - no process, no RSAT/AD module required.
    param([string]$Domain)
    try {
        $root = if ($Domain) { [ADSI]"LDAP://$Domain/RootDSE" } else { [ADSI]"LDAP://RootDSE" }
        $dn = $root.Properties['defaultNamingContext'][0]
        $entry = [ADSI]"LDAP://$dn"
        $searcher = [System.DirectoryServices.DirectorySearcher]::new($entry)
        $searcher.Filter = '(&(objectCategory=computer)(operatingSystem=*))'
        $searcher.PageSize = 1000
        [void]$searcher.PropertiesToLoad.Add('dnshostname')
        $results = $searcher.FindAll()
        $hosts = @()
        foreach ($r in $results) {
            $h = "$($r.Properties['dnshostname'])"
            if ($h) { $hosts += $h }
        }
        $results.Dispose(); $searcher.Dispose()
        return $hosts
    }
    catch { return $null }
}

function Get-ArpTargets {
    $found = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue |
        Where-Object { $_.RemotePort -in 445, 139 -and $_.RemoteAddress -notmatch '^(127\.|0\.0\.0\.0|::)' } |
        ForEach-Object { [void]$found.Add($_.RemoteAddress) }
    Get-NetNeighbor -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -notmatch '^(169\.254\.|224\.|239\.)' -and $_.State -notin 'Unreachable', 'Invalid', 'Inaccessible' } |
        ForEach-Object { [void]$found.Add($_.IPAddress) }
    return @($found)
}

function Get-TargetEntry {
    # Accepts one entry that may itself be a comma/whitespace-separated list
    # (powershell -File passes "-Target a,b,c" as a single string, not an array).
    param([string]$Raw, $List)
    foreach ($part in ("$Raw" -split '[,;\s]+')) {
        $t = $part.Trim()
        if ($t -and -not $List.Contains($t)) { $List.Add($t) }
    }
}

function Get-TargetList {
    $list = [System.Collections.Generic.List[string]]::new()
    if ($Target)     { foreach ($t in $Target) { Get-TargetEntry -Raw $t -List $list } }
    if ($HostFile)   { Get-Content $HostFile -ErrorAction SilentlyContinue | ForEach-Object { Get-TargetEntry -Raw $_ -List $list } }
    if ($Discover) {
        Write-Log 'Discovering domain computers via LDAP'
        $ad = Get-AdComputers
        if ($ad -and $ad.Count -gt 0) {
            Write-Log "- $($ad.Count) computer(s) found in AD"
            $ad | ForEach-Object { if (-not $list.Contains($_)) { $list.Add($_) } }
        }
        else {
            Write-Log 'AD discovery unavailable - falling back to ARP/SMB cache' 'Yellow'
            Get-ArpTargets | ForEach-Object { if (-not $list.Contains($_)) { $list.Add($_) } }
        }
    }
    return @($list)
}

# ======================================================================
# Per-host worker (runs inside runspaces; self-contained)
# ======================================================================
$HostLogic = @'
function Invoke-HostWork {
    param([string]$TargetHost, [hashtable]$Options)

    $out = [pscustomobject]@{
        Host = $TargetHost; Reachable = $false; Error = $null; ShareMethod = $null
        Shares = @(); Acls = @(); AclStatus = 'not-run'; Interesting = @()
    }

    if (-not (Test-TcpPort -ComputerName $TargetHost -Port 445 -TimeoutMs $Options.TimeoutMs)) {
        $out.Error = '445 closed/filtered'
        return $out
    }
    $out.Reachable = $true

    $shares = Get-RemoteShareList -ComputerName $TargetHost -Credential $Options.Credential
    if ($null -eq $shares) { $out.Error = '445 open but share listing blocked (RPC/WinRM)'; return $out }
    $shares = @($shares)
    if ($shares.Count -gt 0) { $out.ShareMethod = $shares[0].Method }

    # ACLs (once per host, one Get-SmbShareAccess call per share)
    if (-not $Options.SkipAcls) {
        $aclRes = Get-RemoteShareAcls -ComputerName $TargetHost -ShareNames @($shares | ForEach-Object { $_.Share }) -Credential $Options.Credential
        $out.Acls = @($aclRes.Aces)
        $out.AclStatus = $aclRes.Status
        if ($aclRes.Error) { $out.Error = $aclRes.Error }
    }
    else { $out.AclStatus = 'skipped' }

    # Directory / effective-access pass
    foreach ($s in $shares) {
        $excluded = $false
        foreach ($e in $Options.ExcludedShares) { if ($s.Share -eq $e) { $excluded = $true } }
        $s | Add-Member -NotePropertyName Excluded -NotePropertyValue $excluded -Force

        if ($excluded -or $Options.NoDirectoryEnum) { continue }
        if ($s.Type -like 'IPC*') { continue }

        $unc = "\\$TargetHost\$($s.Share)"
        $di = Get-ShareDirectoryInfo -UNC $unc -Depth $Options.Depth -Patterns $Options.Patterns -MaxFiles $Options.MaxFiles
        $s | Add-Member -NotePropertyName Enumerated    -NotePropertyValue $di.Enumerated -Force
        $s | Add-Member -NotePropertyName FileCount     -NotePropertyValue $di.FileCount -Force
        $s | Add-Member -NotePropertyName SizeBytes     -NotePropertyValue $di.SizeBytes -Force
        $s | Add-Member -NotePropertyName RootModified  -NotePropertyValue $di.RootModified -Force
        $s | Add-Member -NotePropertyName RecentModified -NotePropertyValue $di.RecentModified -Force
        $s | Add-Member -NotePropertyName Truncated      -NotePropertyValue $di.Truncated -Force
        $s | Add-Member -NotePropertyName EnumError     -NotePropertyValue $di.Error -Force
        $s | Add-Member -NotePropertyName Readable      -NotePropertyValue ([bool]$di.Enumerated) -Force
        foreach ($f in $di.Interesting) {
            $out.Interesting += [pscustomobject]@{ Share = $s.Share; Path = $f.Path; Length = $f.Length; LastWriteTime = $f.LastWriteTime }
        }
    }

    $out.Shares = $shares     # <-- publish the share list to the result container
    return $out
}
Invoke-HostWork -TargetHost $TargetHost -Options $Options
'@

$WorkerScript = [scriptblock]::Create(
    "param([string]`$TargetHost, [hashtable]`$Options)`n" + $CommonCode + "`n" + $HostLogic
)

function Invoke-HostScan {
    param([string[]]$HostList, [hashtable]$Options, [int]$Threads, [int]$TimeoutSeconds)

    if ($HostList.Count -eq 0) { return @() }
    $poolSize = [Math]::Min($Threads, $HostList.Count)
    $pool = [runspacefactory]::CreateRunspacePool(1, $poolSize)
    $pool.Open()

    $total     = $HostList.Count
    $timeoutMs = [int]($TimeoutSeconds * 1000)
    $activity  = 'ShareHunt - probing TCP 445 / collecting shares'

    $queue = [System.Collections.Queue]::new()
    foreach ($h in $HostList) { $queue.Enqueue($h) }
    $inflight = [System.Collections.Generic.List[object]]::new()
    $results  = [System.Collections.Generic.List[object]]::new()

    $stats     = @{ Done = 0; Up = 0; Shares = 0 }   # counters (hashtable = shared by nested funcs)
    $scanStart = Get-Date
    $logStep   = [Math]::Max(1, [Math]::Ceiling($total / 20))   # ~20 milestone status lines per run

    function New-BlankResult {
        param([string]$HostName, [string]$ErrorMessage, [string]$AclStatus)
        [pscustomobject]@{
            Host = $HostName; Reachable = $false; Error = $ErrorMessage; ShareMethod = $null
            Shares = @(); Acls = @(); AclStatus = $AclStatus; Interesting = @()
        }
    }

    function Add-ScanResult {
        param($Result)
        $results.Add($Result)
        $stats.Done++
        if ($Result.Reachable) { $stats.Up++ }
        if ($Result.Shares) { $stats.Shares += @($Result.Shares).Count }
    }

    function Complete-ScanJob {
        param($Job, [ValidateSet('ok', 'timeout', 'error')][string]$Reason, [string]$Detail)
        try {
            switch ($Reason) {
                'ok' {
                    $got = $false
                    foreach ($r in $Job.PS.EndInvoke($Job.Handle)) {
                        if ($r -and $r.PSObject.Properties['Shares']) { Add-ScanResult $r; $got = $true }
                    }
                    if (-not $got) { Add-ScanResult (New-BlankResult -HostName $Job.Host -ErrorMessage 'no result returned by worker' -AclStatus 'error') }
                }
                'timeout' { Add-ScanResult (New-BlankResult -HostName $Job.Host -ErrorMessage "timeout after $Detail s" -AclStatus 'timeout') }
                'error'   { Add-ScanResult (New-BlankResult -HostName $Job.Host -ErrorMessage $Detail -AclStatus 'error') }
            }
        }
        catch { Add-ScanResult (New-BlankResult -HostName $Job.Host -ErrorMessage $_.Exception.Message -AclStatus 'error') }
        finally { $Job.PS.Dispose() }
    }

    function Write-ScanProgress {
        # Live status: progress bar (Write-Progress) + milestone log line with the same info,
        # so status is visible even where progress bars are not rendered (redirected/CI output).
        $d   = $stats.Done
        $pct = [int][Math]::Min(100, [Math]::Floor(($d * 100) / $total))
        $elapsed = (Get-Date) - $scanStart
        $eta = [TimeSpan]::Zero
        if ($d -gt 0 -and $elapsed.TotalSeconds -gt 0) {
            $eta = [TimeSpan]::FromSeconds([Math]::Max(0, ($total - $d) / ($d / $elapsed.TotalSeconds)))
        }
        $line = '{0}/{1} hosts done | {2} reachable | {3} shares | {4} in-flight | elapsed {5:dd\:hh\:mm\:ss} | ETA {6:hh\:mm\:ss}' -f `
            $d, $total, $stats.Up, $stats.Shares, $inflight.Count, $elapsed, $eta
        Write-Progress -Activity $activity -Status $line -PercentComplete $pct -SecondsRemaining ([int][Math]::Max(0, $eta.TotalSeconds))
        if ($d -gt 0 -and (($d % $logStep) -eq 0 -or $d -eq $total)) { Write-Log $line 'Cyan' }
    }

    try {
        while ($inflight.Count -gt 0 -or $queue.Count -gt 0) {
            # Fill free slots; a job's timeout only starts once its worker actually starts.
            while ($queue.Count -gt 0 -and $inflight.Count -lt $poolSize) {
                $h  = $queue.Dequeue()
                $ps = [powershell]::Create().AddScript($WorkerScript).AddArgument($h).AddArgument($Options)
                $ps.RunspacePool = $pool
                $inflight.Add([pscustomobject]@{ PS = $ps; Handle = $ps.BeginInvoke(); Host = $h; Started = Get-Date })
            }

            $finished = 0
            for ($i = $inflight.Count - 1; $i -ge 0; $i--) {
                $j = $inflight[$i]
                if ($j.Handle.AsyncWaitHandle.WaitOne(0)) {
                    Complete-ScanJob -Job $j -Reason 'ok'
                    $inflight.RemoveAt($i); $finished++
                }
                elseif (((Get-Date) - $j.Started).TotalMilliseconds -ge $timeoutMs) {
                    try { $j.PS.Stop() } catch { }
                    Complete-ScanJob -Job $j -Reason 'timeout' -Detail $TimeoutSeconds
                    $inflight.RemoveAt($i); $finished++
                }
            }

            if ($finished -gt 0 -or $stats.Done -eq $total) { Write-ScanProgress }
            if ($finished -eq 0) { Start-Sleep -Milliseconds 150 }
        }
    }
    finally {
        foreach ($j in $inflight) { try { $j.PS.Stop() } catch { }; try { $j.PS.Dispose() } catch { } }
        $inflight.Clear()
        Write-Progress -Activity $activity -Completed
        $pool.Close(); $pool.Dispose()
    }

    return $results
}

# ======================================================================
# Analysis
# ======================================================================
function Get-HuntAnalysis {
    param($HostResults, [string[]]$HighRisk, [string[]]$ExcessiveGroups, [string[]]$DefaultShareNames)

    $allShares = @($HostResults | ForEach-Object { $_.Shares } | Where-Object { $_ })
    $allAcls   = @($HostResults | ForEach-Object { $_.Acls }   | Where-Object { $_ })

    $nonDefault = @($allShares | Where-Object {
        $n = $_.Share
        $isDefault = ($n -match '^[A-Za-z]\$$') -or ($DefaultShareNames -contains $n)
        -not $isDefault -and -not $_.Excluded
    })

    $excessive = @($allAcls | Where-Object {
        $_.AceType -eq 0 -and $_.Access -match 'Read|Write|Full' -and (Test-ExcessiveTrustee -Trustee $_.Trustee -Groups $ExcessiveGroups)
    })

    $highRisk = @($allShares | Where-Object { $HighRisk -contains $_.Share })

    $readable  = @($allShares | Where-Object { $_.Readable -eq $true })

    # "Writable" is ACL-implied (no write tests are performed): an allow ACE granting
    # Write/Full to an excessive group or to the current user.
    $writableKeys = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($a in $allAcls) {
        if ($a.AceType -eq 0 -and $a.Access -match 'Write|Full') {
            $isExcessive = Test-ExcessiveTrustee -Trustee $a.Trustee -Groups $ExcessiveGroups
            $isSelf = $a.Trustee -and $env:USERNAME -and ($a.Trustee -like "*\$env:USERNAME")
            if ($isExcessive -or $isSelf) { [void]$writableKeys.Add("$($a.Host)|$($a.Share)") }
        }
    }
    $writable = @($allShares | Where-Object { $writableKeys.Contains("$($_.__Host)|$($_.Share)") })
    $recent    = @($allShares | Where-Object { $_.RecentModified -eq $true })

    $topNames = @($allShares | Group-Object Share | Sort-Object Count -Descending | Select-Object -First 5)
    $topTrustees = @($excessive | Group-Object Trustee | Sort-Object Count -Descending | Select-Object -First 5)

    return [pscustomobject]@{
        HostsTotal     = @($HostResults).Count
        HostsReachable = @($HostResults | Where-Object Reachable).Count
        HostsListed    = @($HostResults | Where-Object { $_.Shares.Count -gt 0 }).Count
        HostsExcessive = @($HostResults | Where-Object {
                @($_.Acls | Where-Object { $_.AceType -eq 0 -and $_.Access -match 'Read|Write|Full' -and (Test-ExcessiveTrustee -Trustee $_.Trustee -Groups $ExcessiveGroups) }).Count -gt 0
            }).Count
        SharesTotal    = $allShares.Count
        SharesNonDefault = $nonDefault.Count
        SharesHighRisk = $highRisk.Count
        SharesReadable = $readable.Count
        SharesWritable = $writable.Count
        SharesRecent   = $recent.Count
        AclsTotal      = $allAcls.Count
        AclsExcessive  = $excessive.Count
        TopNames       = $topNames
        TopTrustees    = $topTrustees
        NonDefault     = $nonDefault
        Excessive      = $excessive
        HighRisk       = $highRisk
        Readable       = $readable
        Writable       = $writable
    }
}

# ======================================================================
# Reporting
# ======================================================================
function Format-ByteSize {
    param([int64]$Bytes)
    if ($null -eq $Bytes) { return 'n/a' }
    switch ($Bytes) {
        { $_ -ge 1TB } { return '{0:N2} TB' -f ($Bytes / 1TB) }
        { $_ -ge 1GB } { return '{0:N2} GB' -f ($Bytes / 1GB) }
        { $_ -ge 1MB } { return '{0:N2} MB' -f ($Bytes / 1MB) }
        { $_ -ge 1KB } { return '{0:N2} KB' -f ($Bytes / 1KB) }
        default { return "$Bytes B" }
    }
}

function New-HtmlReport {
    param([string]$Path, $Analysis, $HostResults, [hashtable]$Meta)

    $e = { param($v) [System.Net.WebUtility]::HtmlEncode("$v") }
    $sb = [System.Text.StringBuilder]::new()

    [void]$sb.AppendLine('<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">')
    [void]$sb.AppendLine('<title>ShareHunt Report</title><style>')
    [void]$sb.AppendLine(@'
body{font-family:Segoe UI,Roboto,Arial,sans-serif;background:#0f141a;color:#e6edf3;margin:0;padding:26px}
h1{font-size:24px;margin:0 0 4px} h2{font-size:17px;color:#7ee787;border-bottom:1px solid #2b3644;padding-bottom:6px;margin-top:32px}
.sub{color:#9fb0c3;font-size:13px;margin-bottom:18px}
.cards{display:flex;flex-wrap:wrap;gap:10px;margin:14px 0}
.card{background:#161d26;border:1px solid #2b3644;border-radius:8px;padding:12px 16px;min-width:120px;text-align:center}
.card .n{font-size:22px;font-weight:700;color:#4da3ff} .card .l{font-size:11px;color:#9fb0c3;text-transform:uppercase;letter-spacing:.6px}
.card.bad .n{color:#ff6b6b} .card.warn .n{color:#f0b429} .card.good .n{color:#3fb950}
table{width:100%;border-collapse:collapse;font-size:13px;margin:10px 0}
th,td{border:1px solid #2b3644;padding:6px 9px;text-align:left;vertical-align:top}
th{background:#1b2430;color:#cfe0f0;font-size:12px;text-transform:uppercase}
tr:nth-child(even) td{background:#131a22}
.tag{display:inline-block;font-size:11px;padding:1px 7px;border-radius:9px;border:1px solid #2b3644;background:#1c2531;color:#9fb0c3}
.tag.red{border-color:#7d2b30;color:#ff8080;background:#231416}
.tag.amber{border-color:#7a5b17;color:#f0b429;background:#241d0d}
.tag.green{border-color:#1f6b3c;color:#58d68d;background:#0e2118}
.muted{color:#9fb0c3;font-size:12.5px}
.footer{margin-top:34px;color:#9fb0c3;font-size:12px;text-align:center}
'@)
    [void]$sb.AppendLine('</style></head><body>')

    [void]$sb.AppendLine("<h1>ShareHunt &mdash; SMB Share Audit Report</h1>")
    [void]$sb.AppendLine("<div class='sub'>Mimics NetSPI PowerHuntShares core workflow &bull; generated $($Meta['Generated']) &bull; runtime $($Meta['Runtime']) &bull; mode $($Meta['Mode'])</div>")

    # Summary cards
    [void]$sb.AppendLine('<div class="cards">')
    foreach ($c in @(
        @{ N = $Analysis.HostsTotal;     L = 'Hosts targeted';  C = '' },
        @{ N = $Analysis.HostsReachable; L = '445 reachable';   C = '' },
        @{ N = $Analysis.SharesTotal;    L = 'Shares found';    C = '' },
        @{ N = $Analysis.SharesNonDefault; L = 'Non-default';   C = 'warn' },
        @{ N = $Analysis.AclsExcessive;   L = 'Excessive ACLs'; C = 'bad' },
        @{ N = $Analysis.SharesReadable;  L = 'Readable';       C = 'warn' },
        @{ N = $Analysis.SharesWritable;  L = 'Writable';       C = 'bad' },
        @{ N = $Analysis.SharesHighRisk;  L = 'High risk';      C = 'bad' }
    )) {
        [void]$sb.AppendLine("<div class='card $($c.C)'><div class='n'>$($c.N)</div><div class='l'>$($c.L)</div></div>")
    }
    [void]$sb.AppendLine('</div>')

    # Excessive ACLs
    [void]$sb.AppendLine("<h2>Excessive Privileges (2)</h2>".Replace('(2)', "($($Analysis.AclsExcessive))"))
    if ($Analysis.AclsExcessive.Count -gt 0) {
        [void]$sb.AppendLine('<table><tr><th>Host</th><th>Share</th><th>Trustee</th><th>Access</th><th>Mask</th></tr>')
        foreach ($a in ($Analysis.Excessive | Select-Object -First 200)) {
            $maskStr = if ($null -eq $a.AccessMask) { 'n/a' } else { '0x' + [Convert]::ToString([int64]$a.AccessMask, 16) }
            [void]$sb.AppendLine("<tr><td>$(& $e $a.Host)</td><td>$(& $e $a.Share)</td><td>$(& $e $a.Trustee)</td><td><span class='tag red'>$(& $e $a.Access)</span></td><td>$maskStr</td></tr>")
        }
        [void]$sb.AppendLine('</table>')
    }
    else { [void]$sb.AppendLine("<p class='muted'>None identified.</p>") }

    # High risk
    [void]$sb.AppendLine("<h2>High-Risk Shares ($($Analysis.SharesHighRisk))</h2>")
    if ($Analysis.HighRisk.Count -gt 0) {
        [void]$sb.AppendLine('<table><tr><th>Host</th><th>Share</th><th>Path</th><th>Type</th><th>Readable</th></tr>')
        foreach ($s in ($Analysis.HighRisk | Select-Object -First 200)) {
            [void]$sb.AppendLine("<tr><td>$(& $e $s.__Host)</td><td>$(& $e $s.Share)</td><td>$(& $e $s.Path)</td><td>$(& $e $s.Type)</td><td>$(& $e $s.Readable)</td></tr>")
        }
        [void]$sb.AppendLine('</table>')
    }
    else { [void]$sb.AppendLine("<p class='muted'>None identified.</p>") }

    # Non-default shares
    [void]$sb.AppendLine("<h2>Non-Default Shares ($($Analysis.SharesNonDefault))</h2>")
    if ($Analysis.NonDefault.Count -gt 0) {
        [void]$sb.AppendLine('<table><tr><th>Host</th><th>Share</th><th>Path</th><th>Files</th><th>Size</th><th>Modified</th><th>Recent</th></tr>')
        foreach ($s in ($Analysis.NonDefault | Select-Object -First 300)) {
            $recent = if ($s.RecentModified) { "<span class='tag amber'>90d</span>" } else { '' }
            [void]$sb.AppendLine("<tr><td>$(& $e $s.__Host)</td><td>$(& $e $s.Share)</td><td>$(& $e $s.Path)</td><td>$(& $e $s.FileCount)</td><td>$(Format-ByteSize $s.SizeBytes)</td><td>$(& $e $s.RootModified)</td><td>$recent</td></tr>")
        }
        [void]$sb.AppendLine('</table>')
    }
    else { [void]$sb.AppendLine("<p class='muted'>None identified.</p>") }

    # Interesting files
    $allInteresting = @($HostResults | ForEach-Object { $_.Interesting })
    [void]$sb.AppendLine("<h2>Interesting Files ($($allInteresting.Count))</h2>")
    if ($allInteresting.Count -gt 0) {
        [void]$sb.AppendLine('<table><tr><th>Host</th><th>Path</th><th>Size</th><th>Modified</th></tr>')
        foreach ($f in ($allInteresting | Select-Object -First 300)) {
            [void]$sb.AppendLine("<tr><td>$(& $e $f.__Host)</td><td>$(& $e $f.Path)</td><td>$(Format-ByteSize $f.Length)</td><td>$(& $e $f.LastWriteTime)</td></tr>")
        }
        [void]$sb.AppendLine('</table>')
    }
    else { [void]$sb.AppendLine("<p class='muted'>None identified (filename-pattern matching only; no content inspection).</p>") }

    # Top names / trustees
    [void]$sb.AppendLine('<h2>Top Share Names</h2><table><tr><th>Name</th><th>Count</th></tr>')
    foreach ($g in $Analysis.TopNames) { [void]$sb.AppendLine("<tr><td>$(& $e $g.Name)</td><td>$($g.Count)</td></tr>") }
    [void]$sb.AppendLine('</table>')

    [void]$sb.AppendLine('<h2>Top Excessive Trustees</h2><table><tr><th>Trustee</th><th>ACEs</th></tr>')
    foreach ($g in $Analysis.TopTrustees) { [void]$sb.AppendLine("<tr><td>$(& $e $g.Name)</td><td>$($g.Count)</td></tr>") }
    [void]$sb.AppendLine('</table>')

    # Host results
    [void]$sb.AppendLine("<h2>Host Results ($($Analysis.HostsTotal))</h2><table><tr><th>Host</th><th>445</th><th>Shares</th><th>ACLs</th><th>Notes</th></tr>")
    foreach ($h in $HostResults) {
        $cls = if ($h.Reachable) { "<span class='tag green'>open</span>" } else { "<span class='tag'>closed</span>" }
        [void]$sb.AppendLine("<tr><td>$(& $e $h.Host)</td><td>$cls</td><td>$($h.Shares.Count)</td><td>$(& $e $h.AclStatus)</td><td>$(& $e $h.Error)</td></tr>")
    }
    [void]$sb.AppendLine('</table>')

    # Remediation
    [void]$sb.AppendLine('<h2>Remediation Guidance</h2><ul>')
    [void]$sb.AppendLine('<li>Remove "Everyone"/"Authenticated Users"/"Domain Users" ACEs from share ACLs where business need is not proven; prefer security-group scoping.</li>')
    [void]$sb.AppendLine('<li>Review every non-default share: owner, business purpose, and whether NTFS permissions override weak share permissions.</li>')
    [void]$sb.AppendLine('<li>Treat <code>c$</code>/<code>admin$</code>/<code>wwwroot</code>/<code>inetpub</code> exposure as high priority; restrict to administrative groups.</li>')
    [void]$sb.AppendLine('<li>Investigate interesting files (credentials, backups, keys) found on shares and relocate them to access-controlled storage.</li>')
    [void]$sb.AppendLine('<li>Re-run this audit quarterly; share ACLs drift as teams grant temporary access.</li>')
    [void]$sb.AppendLine('</ul>')

    [void]$sb.AppendLine("<div class='footer'>ShareHunt &bull; read-only audit &bull; no file contents were read &bull; generated for authorized testing only</div>")
    [void]$sb.AppendLine('</body></html>')

    [System.IO.File]::WriteAllText($Path, $sb.ToString())
}

# ======================================================================
# SelfTest
# ======================================================================
if ($SelfTest) {
    Write-Banner 'ShareHunt self-test (local only, no remote traffic)'
    $fail = 0
    function Show-Check($name, $ok, $detail = '') {
        if (-not $ok) { $script:fail++ }
        $mark = if ($ok) { '[PASS]' } else { '[FAIL]' }
        $color = if ($ok) { 'Green' } else { 'Red' }
        Write-Host ("  {0} {1}{2}" -f $mark, $name, $(if ($detail) { " - $detail" } else { '' })) -ForegroundColor $color
    }

    Show-Check 'PowerShell >= 5.1' ($PSVersionTable.PSVersion -ge [version]'5.1') "$($PSVersionTable.PSVersion)"
    Show-Check 'Helper functions loaded' ([bool](Get-Command Test-TcpPort, Get-RemoteShareList, Get-RemoteShareAcls, Get-ShareDirectoryInfo -ErrorAction SilentlyContinue | Select-Object -First 4))
    Show-Check 'TCP probe works (127.0.0.1:445)' (Test-TcpPort -ComputerName '127.0.0.1' -Port 445)

    $local = @(Get-SmbShare -ErrorAction SilentlyContinue)
    Show-Check 'Local share listing works' ($local.Count -gt 0) "$($local.Count) shares"

    $aclTest = Get-RemoteShareAcls -ComputerName '127.0.0.1' -ShareNames @('C$', 'IPC$')
    Show-Check 'Share ACL collection (Get-SmbShareAccess/CIM)' ($aclTest.Status -eq 'ok' -and @($aclTest.Aces).Count -gt 0) "$(@($aclTest.Aces).Count) ACE(s) on localhost [$($aclTest.Status)]"

    $di = Get-ShareDirectoryInfo -UNC '\\127.0.0.1\C$' -Depth 0 -Patterns $InterestingFilePatterns -MaxFiles 50
    Show-Check 'Directory stats work' ($di.Enumerated -eq $true) "root modified $($di.RootModified)"

    Show-Check 'Excessive-trustee logic' (
        (Test-ExcessiveTrustee -Trustee 'BUILTIN\Users' -Groups $ExcessiveGroups) -and
        (Test-ExcessiveTrustee -Trustee 'DEMO\Domain Users' -Groups $ExcessiveGroups) -and
        -not (Test-ExcessiveTrustee -Trustee 'DEMO\SQL-Admins' -Groups $ExcessiveGroups)
    )
    Show-Check 'Interesting-file matcher' (
        (Test-InterestingFile -FileName 'backup.kdbx' -Patterns $InterestingFilePatterns) -and
        -not (Test-InterestingFile -FileName 'readme.txt' -Patterns $InterestingFilePatterns)
    )
    Show-Check 'Access-mask classifier' (
        ((ConvertTo-AccessFlags -Mask 0x120089) -eq 'Read') -and
        ((ConvertTo-AccessFlags -Mask 0x1F01FF) -eq 'Full')
    )

    $pool = $null
    try { $pool = [runspacefactory]::CreateRunspacePool(1, 2); $pool.Open(); Show-Check 'Runspace pool (threading)' $true } catch { Show-Check 'Runspace pool (threading)' $false }
    finally { if ($pool) { $pool.Close(); $pool.Dispose() } }

    $tmpDir = Join-Path $env:TEMP ("sharehunt_selftest_" + [guid]::NewGuid().ToString('N').Substring(0, 6))
    New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null
    $csvOk = $false; $htmlOk = $false
    try {
        @([pscustomobject]@{ A = 1 }) | Export-Csv -Path (Join-Path $tmpDir 't.csv') -NoTypeInformation -ErrorAction Stop
        $csvOk = Test-Path (Join-Path $tmpDir 't.csv')
        $fake = [pscustomobject]@{ HostsTotal=0;HostsReachable=0;HostsListed=0;HostsExcessive=0;SharesTotal=0;SharesNonDefault=0;SharesHighRisk=0;SharesReadable=0;SharesWritable=0;SharesRecent=0;AclsTotal=0;AclsExcessive=0;TopNames=@();TopTrustees=@();NonDefault=@();Excessive=@();HighRisk=@();Readable=@();Writable=@() }
        New-HtmlReport -Path (Join-Path $tmpDir 't.html') -Analysis $fake -HostResults @() -Meta @{ Generated = (Get-Date); Runtime = '0s'; Mode = 'selftest' }
        $htmlOk = Test-Path (Join-Path $tmpDir 't.html')
    }
    catch { }
    Show-Check 'CSV writer' $csvOk
    Show-Check 'HTML report generator' $htmlOk
    Remove-Item $tmpDir -Recurse -Force -ErrorAction SilentlyContinue

    $ad = Get-AdComputers
    Show-Check 'AD LDAP discovery (may be N/A off-domain)' $true $(if ($ad) { "$($ad.Count) computer(s)" } else { 'not domain-joined / unavailable - ARP fallback will be used' })

    Write-Host ''
    if ($fail -eq 0) { Write-Host '  RESULT: ALL CHECKS PASSED - tool is working.' -ForegroundColor Green; exit 0 }
    else { Write-Host "  RESULT: $fail check(s) FAILED." -ForegroundColor Red; exit 1 }
}

# ======================================================================
# Main
# ======================================================================
Write-Banner 'ShareHunt - SMB share audit (PowerHuntShares-style)'
Write-Host @'
 This function automates the following tasks:
   o Discover targets (AD LDAP / ARP / file / explicit)
   o Filter hosts by TCP 445 (no ping sweep)
   o Enumerate SMB shares and share ACLs
   o Identify excessive privileges and high-risk shares
   o Enumerate directory listings and interesting files
   o Generate CSV detail files and an HTML summary report
 Note: read-only. No file contents are read.
'@ -ForegroundColor DarkGray

if (-not $OutputDirectory) {
    $OutputDirectory = Join-Path (Get-Location) ("ShareHunt-{0}" -f (Get-Date -Format 'MMddyyyyHHmmss'))
}
New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
Write-Log "Output directory: $OutputDirectory"

# --- Target acquisition
Write-Banner 'SHARE DISCOVERY' 'DarkCyan'
$targets = @(Get-TargetList)
if ($targets.Count -eq 0) {
    Write-Log 'No targets. Use -Target, -HostFile or -Discover (or -SelfTest).' 'Red'
    exit 2
}
Write-Log "- $($targets.Count) target(s) to probe on TCP 445"

# --- Options passed to workers
$workerOptions = @{
    TimeoutMs         = 800
    Depth             = $Depth
    Patterns          = $InterestingFilePatterns
    ExcludedShares    = $ExcludedShares
    NoDirectoryEnum   = [bool]$NoDirectoryEnum
    Credential        = $Credential
    SkipAcls          = $false
    MaxFiles          = 5000
}

# --- Host scan
Write-Banner 'SHARE DISCOVERY - PROBING' 'DarkCyan'
Write-Log "Scanning $($targets.Count) host(s) with $Threads threads (timeout ${RunspaceTimeoutSeconds}s) - live progress below"
$hostResults = @(Invoke-HostScan -HostList $targets -Options $workerOptions -Threads $Threads -TimeoutSeconds $RunspaceTimeoutSeconds)
$probeElapsed = '{0:hh\:mm\:ss}' -f ((Get-Date) - $script:StartTime)
Write-Log "- probe pass completed in $probeElapsed ($(@($hostResults).Count) host result(s) collected)"

$reachable = @($hostResults | Where-Object Reachable).Count
$shareHosts = @($hostResults | Where-Object { $_.Shares.Count -gt 0 }).Count
$totalShares = @($hostResults | ForEach-Object { $_.Shares }).Count
Write-Log "- $reachable host(s) had TCP 445 open"
Write-Log "- $shareHosts host(s) yielded $totalShares SMB share(s)"
Write-Log "- ACLs collected: $(@($hostResults | Where-Object { $_.AclStatus -eq 'ok' }).Count) ok, $(@($hostResults | Where-Object { $_.AclStatus -eq 'partial' }).Count) partial, $(@($hostResults | Where-Object { $_.AclStatus -eq 'denied' }).Count) denied"

# --- Tag shares/ACLs/files with their host for reporting
foreach ($h in $hostResults) {
    foreach ($s in $h.Shares) { $s | Add-Member -NotePropertyName __Host -NotePropertyValue $h.Host -Force }
    foreach ($a in $h.Acls)   { $a | Add-Member -NotePropertyName Host -NotePropertyValue $h.Host -Force }
    foreach ($f in $h.Interesting) { $f | Add-Member -NotePropertyName __Host -NotePropertyValue $h.Host -Force }
}

# --- Analysis
Write-Banner 'SHARE ANALYSIS' 'DarkCyan'
$defaultNames = @('ipc$', 'print$', 'prnproc$', 'printer', 'netlogon', 'sysvol', 'admin$')
$analysis = Get-HuntAnalysis -HostResults $hostResults -HighRisk $HighRiskShares -ExcessiveGroups $ExcessiveGroups -DefaultShareNames $defaultNames
Write-Log "- $($analysis.SharesNonDefault) non-default share(s) across $(@($analysis.NonDefault | Select-Object -ExpandProperty __Host -Unique).Count) system(s)"
Write-Log "- $($analysis.AclsExcessive) potentially excessive ACL(s) across $($analysis.HostsExcessive) system(s)" $(if ($analysis.AclsExcessive) { 'Yellow' } else { 'Gray' })
Write-Log "- $($analysis.SharesReadable) readable share(s); $($analysis.SharesWritable) writable; $($analysis.SharesHighRisk) high-risk"
Write-Log "- $($analysis.SharesRecent) share(s) modified in the last 90 days"

# --- Reports
Write-Banner 'SHARE REPORT' 'DarkCyan'
$allSharesFlat = @($hostResults | ForEach-Object { $_.Shares })
$allAclsFlat = @($hostResults | ForEach-Object { $_.Acls })
$allFilesFlat = @($hostResults | ForEach-Object { $_.Interesting })

$hostResults | Select-Object Host, Reachable, ShareMethod, AclStatus, Error,
    @{ n = 'ShareCount'; e = { $_.Shares.Count } } |
    Export-Csv -Path (Join-Path $OutputDirectory 'Hosts.csv') -NoTypeInformation

$allSharesFlat | Select-Object __Host, Share, Path, Type, Excluded, Readable, Enumerated, FileCount, Truncated, SizeBytes, RootModified, RecentModified, EnumError, Method |
    Export-Csv -Path (Join-Path $OutputDirectory 'Shares.csv') -NoTypeInformation

$allAclsFlat | Select-Object Host, Share, Trustee, Access, AccessMask, AceType |
    Export-Csv -Path (Join-Path $OutputDirectory 'ShareACLs.csv') -NoTypeInformation

$allFilesFlat | Select-Object __Host, Share, Path, Length, LastWriteTime |
    Export-Csv -Path (Join-Path $OutputDirectory 'InterestingFiles.csv') -NoTypeInformation

$htmlPath = Join-Path $OutputDirectory 'ShareHuntReport.html'
New-HtmlReport -Path $htmlPath -Analysis $analysis -HostResults $hostResults -Meta @{
    Generated = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    Runtime   = ('{0:hh\:mm\:ss}' -f ((Get-Date) - $script:StartTime))
    Mode      = "target=$($targets.Count) threads=$Threads depth=$Depth dirEnum=$(-not $NoDirectoryEnum)"
}

Write-Log "CSV files    : $OutputDirectory\*.csv"
Write-Log "HTML report  : $htmlPath" 'Green'

Write-Host ''
Write-Host ('-' * 63)
Write-Host ("  Hosts: {0} targeted / {1} reachable / {2} with shares" -f $analysis.HostsTotal, $analysis.HostsReachable, $analysis.HostsListed)
Write-Host ("  Shares: {0} total / {1} non-default / {2} readable / {3} writable / {4} high-risk" -f `
        $analysis.SharesTotal, $analysis.SharesNonDefault, $analysis.SharesReadable, $analysis.SharesWritable, $analysis.SharesHighRisk)
Write-Host ("  ACLs: {0} collected / {1} potentially excessive" -f $analysis.AclsTotal, $analysis.AclsExcessive)
Write-Host ('-' * 63)
Write-Host ''
