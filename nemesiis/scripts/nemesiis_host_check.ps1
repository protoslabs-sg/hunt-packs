<#
.SYNOPSIS
  Read-only host check for NemesIIS (CVE-2026-142748) and the related IIS vulnerabilities
  CVE-2026-105519 and CVE-2026-145705 (IIS2Bleed) on an IIS server.

.DESCRIPTION
  Run as Administrator on each IIS server. Changes nothing (reading files can update
  their last-access time; take a forensic image first if the server may go to court).
  Reports:
    - Windows, IIS and .NET Framework versions, and whether the update listed for them is installed
      (for the two Windows vulnerabilities, whether Windows is at or past the fixed build)
    - whether a restart is still needed
    - whether HTTP/2 or HTTP/3 is on, which IIS2Bleed needs
    - which IIS applications run classic ASP.NET
    - whether machine keys are fixed in configuration (replace them if compromise is suspected)
    - compromise signals: suspicious scheduled tasks, processes started by w3wp.exe
      (from Sysmon or Security 4688 logs) including commands that read the machine keys,
      attacker tools on disk, marker strings in compiled ASP.NET assemblies
  Windows PowerShell 5.1, no modules required.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\nemesiis_host_check.ps1
  powershell -ExecutionPolicy Bypass -File .\nemesiis_host_check.ps1 -Json | Out-File -Encoding utf8 host.json
#>
#Requires -RunAsAdministrator
param([switch]$Json, [int]$Days = 30)

$ErrorActionPreference = 'Continue'
$since = (Get-Date).AddDays(-$Days)
$r = [ordered]@{ host = $env:COMPUTERNAME; checked_at = (Get-Date).ToString('s'); findings = @() }
# category: patch | compromise | info
function Add-Finding($category, $severity, $what, $detail) {
  $script:r.findings += [pscustomobject]@{ category = $category; severity = $severity; what = $what; detail = $detail }
}
# PS 5.1 ignores -Depth when -Include is given, so filter names after a bounded walk.
function Find-Files($root, $depth, $patterns) {
  if (-not $root -or -not (Test-Path -LiteralPath $root)) { return }
  Get-ChildItem -LiteralPath $root -Recurse -Depth $depth -File -Force -ErrorAction SilentlyContinue |
    Where-Object { $n = $_.Name; $patterns | Where-Object { $n -like $_ } }
}
function Read-Text($path) { try { [IO.File]::ReadAllText($path) } catch { '' } }
function Strip-XmlComments($t) { [regex]::Replace($t, '<!--.*?-->', '', 'Singleline') }

# --- Versions ---------------------------------------------------------------
$os = Get-CimInstance Win32_OperatingSystem
$build = [int]$os.BuildNumber
$boot = $os.LastBootUpTime
$r.os = $os.Caption
$r.os_build = $build
$ubr = [int](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue).UBR
$r.os_ubr = $ubr
$r.last_boot = $boot.ToString('s')
$inet = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\InetStp' -ErrorAction SilentlyContinue
$r.iis = if ($inet) { $inet.VersionString } else { $null }
$rel = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue).Release
$r.dotnet_release = $rel
$r.dotnet = if ($rel -ge 533320) { '4.8.1' } elseif ($rel -ge 528040) { '4.8' } elseif ($rel) { 'older than 4.8' } else { 'not found' }

# --- Patch status (only updates confirmed in references/indicators.md) -----
$hotfixes = @(Get-HotFix -ErrorAction SilentlyContinue)
$isServer = $os.ProductType -ne 1
$osName = if (-not $isServer) { "Windows client build $build" } else { switch ($build) { 26100 { 'Server 2025' } 20348 { 'Server 2022' } 17763 { 'Server 2019' } 14393 { 'Server 2016' } 9600 { 'Server 2012 R2' } 9200 { 'Server 2012' } default { "build $build" } } }
$r.os_family = $osName
$kb = @{ '142748' = $null }
if (-not $isServer) { }
elseif ($build -eq 26100) { $kb['142748'] = 'KB5137282' }
elseif ($build -eq 20348) { $kb['142748'] = if ($r.dotnet -eq '4.8.1') { 'KB5137284' } else { 'KB5137287' } }
# The two Windows vulnerabilities are fixed in cumulative Windows updates: any later monthly update
# also carries the fix, so compare the running build (build.UBR) with the first fixed build.
$osFix = @{
  '105519' = @{ 26100 = 'KB5143580', 34034; 20348 = 'KB5143584', 6019; 17763 = 'KB5143582', 9625; 14393 = 'KB5143581', 9784 }
  '145705' = @{ 26100 = 'KB5134635', 34029; 20348 = 'KB5133464', 6016; 17763 = 'KB5134640', 9623 }
}

$pending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
           (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
$r.reboot_pending = $pending

function Get-PatchState($cve) {
  $id = $kb[$cve]
  if ($cve -eq '142748' -and $isServer -and $build -in 9200, 9600) { return [pscustomobject]@{ kb = $null; state = 'NO_FIX'; installed_on = $null } }
  if (-not $id) { return [pscustomobject]@{ kb = $null; state = 'CHECK_MSRC'; installed_on = $null } }
  $h = $hotfixes | Where-Object HotFixID -eq $id | Select-Object -First 1
  if (-not $h) { return [pscustomobject]@{ kb = $id; state = 'KB_NOT_FOUND'; installed_on = $null } }
  $on = if ($h.InstalledOn) { $h.InstalledOn.Date } else { $null }
  # InstalledOn has no time of day: installed after the boot date, or a pending restart, means not in effect yet.
  $state = if ($pending -or ($on -and $on -gt $boot.Date)) { 'PATCHED_RESTART_NEEDED' } else { 'PATCHED' }
  [pscustomobject]@{ kb = $id; state = $state; installed_on = if ($on) { $on.ToString('yyyy-MM-dd') } else { $null }; same_day_as_boot = [bool]($on -and $on -eq $boot.Date) }
}
function Get-OsPatchState($cve) {
  if (-not $isServer) { return [pscustomobject]@{ kb = $null; state = 'CHECK_MSRC'; fixed_build = $null } }
  $f = $osFix[$cve][$build]
  if (-not $f) { return [pscustomobject]@{ kb = $null; state = 'NO_FIX_LISTED'; fixed_build = $null } }
  $fixed = "$build.$($f[1])"
  $state = if ($ubr -lt $f[1]) { 'BELOW_FIXED_BUILD' } elseif ($pending) { 'PATCHED_RESTART_NEEDED' } else { 'PATCHED' }
  [pscustomobject]@{ kb = $f[0]; state = $state; fixed_build = $fixed }
}
$r.cve_2026_142748 = Get-PatchState '142748'
$r.cve_2026_105519 = Get-OsPatchState '105519'
$r.cve_2026_145705 = Get-OsPatchState '145705'
foreach ($c in @(@('CVE-2026-142748', $r.cve_2026_142748), @('CVE-2026-105519', $r.cve_2026_105519), @('CVE-2026-145705 (IIS2Bleed)', $r.cve_2026_145705))) {
  $name = $c[0]; $p = $c[1]
  switch ($p.state) {
    'BELOW_FIXED_BUILD' { Add-Finding 'patch' 'HIGH' "${name}: Windows build $build.$ubr is below the fixed build $($p.fixed_build)" "Install $($p.kb) or any later monthly Windows update, then restart$(if ($pending) { ' (a restart is already pending: it may be for this update)' })" }
    'NO_FIX_LISTED' { Add-Finding 'patch' 'INFO' "${name}: Microsoft lists no update for $osName" 'Not listed is not the same as not affected: see references/indicators.md' }
    'KB_NOT_FOUND' { Add-Finding 'patch' 'HIGH' "$name update $($p.kb) not found" "$osName, .NET $($r.dotnet). Not installed, or replaced by a later .NET update: confirm in your patch tool or the Security Update Guide" }
    'NO_FIX' { Add-Finding 'patch' 'HIGH' "${name}: no update listed for $osName" 'Take the server off the internet or migrate the app' }
    'PATCHED_RESTART_NEEDED' { Add-Finding 'patch' 'HIGH' "$name update $($p.kb) installed but a restart is still needed" 'Restart the server (the pending restart may be for another update; restart anyway)' }
    'CHECK_MSRC' { Add-Finding 'patch' 'INFO' "${name}: no update for $osName / .NET $($r.dotnet) in this pack's sources" 'Look it up in the Microsoft Security Update Guide' }
  }
  if ($p.state -eq 'PATCHED' -and $p.same_day_as_boot) { Add-Finding 'patch' 'INFO' "$name update $($p.kb) installed on the day of the last restart" 'Confirm the restart came after the install' }
}

# --- IIS applications ---------------------------------------------------------
$apps = @(); $appsParsed = $false
$cfgPath = "$env:windir\System32\inetsrv\config\applicationHost.config"
$redir = "$env:windir\System32\inetsrv\config\redirection.config"
if (Test-Path $redir) {
  $rx = [regex]::Match((Strip-XmlComments (Read-Text $redir)), '<configurationRedirection[^>]*enabled\s*=\s*"true"[^>]*path\s*=\s*"([^"]+)"')
  if (-not $rx.Success) { $rx = [regex]::Match((Strip-XmlComments (Read-Text $redir)), '<configurationRedirection[^>]*path\s*=\s*"([^"]+)"[^>]*enabled\s*=\s*"true"') }
  if ($rx.Success) { $cfgPath = Join-Path $rx.Groups[1].Value 'applicationHost.config'; $r.shared_configuration = $rx.Groups[1].Value }
}
$cfgText = Read-Text $cfgPath
if ($cfgText) {
  [xml]$cfg = $cfgText
  $ah = $cfg.configuration.'system.applicationHost'
  $poolDefaults = $ah.applicationPools.applicationPoolDefaults
  $defaultRuntime = if ($poolDefaults -and $poolDefaults.HasAttribute('managedRuntimeVersion')) { $poolDefaults.GetAttribute('managedRuntimeVersion') } else { 'v4.0' }
  $pools = @{}
  foreach ($p in $ah.applicationPools.add) {
    $pools[$p.name] = if ($p.HasAttribute('managedRuntimeVersion')) { $p.GetAttribute('managedRuntimeVersion') } else { $defaultRuntime }
  }
  $sitesDefaultPool = if ($ah.sites.applicationDefaults -and $ah.sites.applicationDefaults.applicationPool) { $ah.sites.applicationDefaults.applicationPool } else { 'DefaultAppPool' }
  foreach ($site in $ah.sites.site) {
    foreach ($app in $site.application) {
      $appsParsed = $true
      $pool = if ($app.applicationPool) { $app.applicationPool } elseif ($site.applicationDefaults -and $site.applicationDefaults.applicationPool) { $site.applicationDefaults.applicationPool } else { $sitesDefaultPool }
      $vdirs = @($app.virtualDirectory | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.physicalPath) })
      $phys = @($app.virtualDirectory | Where-Object path -eq '/' | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.physicalPath) }) | Select-Object -First 1
      $runtime = if ($pools.ContainsKey($pool)) { $pools[$pool] } else { $defaultRuntime }
      $kind = 'static or unknown'; $evidence = @(); $vb = $false
      if (-not $phys -or -not (Test-Path -LiteralPath $phys)) { $kind = 'unknown (path not readable)' }
      else {
        $wcText = Strip-XmlComments (Read-Text (Join-Path $phys 'web.config'))
        if ($wcText -match 'AspNetCoreModule') { $kind = 'ASP.NET Core (not affected)'; $evidence += 'web.config: AspNetCoreModule' }
        else {
          $files = @(foreach ($v in $vdirs) { Find-Files $v 4 @('*.aspx', '*.ascx', '*.master', '*.asmx', '*.ashx', '*.svc', '*.cshtml', '*.vbhtml', 'Global.asax') })
          if ($files.Count) { $evidence += 'files: ' + ((@($files | Select-Object -First 3) | ForEach-Object Name) -join ', ') }
          if (Test-Path (Join-Path $phys 'bin\*.dll')) { $evidence += 'bin\*.dll' }
          if ($runtime -like 'v4*' -or $runtime -like 'v2*') {
            $kind = if ($evidence.Count) { 'classic ASP.NET (affected stack)' } else { 'classic ASP.NET pool, no ASP.NET files found' }
          } elseif ($evidence.Count) { $kind = 'ASP.NET files but pool is No Managed Code' }
          # Anything here can legitimately make w3wp.exe start the VB compiler.
          $vb = ($wcText -match '<compilation[^>]*defaultLanguage\s*=\s*["''](vb|vbs|visualbasic)["'']') -or
                [bool](Find-Files (Join-Path $phys 'App_Code') 6 @('*.vb')) -or
                [bool]($files | Where-Object Extension -eq '.vbhtml' | Select-Object -First 1) -or
                [bool]($files | Where-Object { (Read-Text $_.FullName) -match 'Language\s*=\s*["'']?\s*(VB|VBScript|VisualBasic)\b' } | Select-Object -First 1)
          if ($vb) { $evidence += 'VB.NET code' }
        }
      }
      $apps += [pscustomobject]@{ site = $site.name; path = $app.path; pool = $pool; pool_runtime = if ($runtime) { $runtime } else { 'No Managed Code' }; physical_path = $phys; all_paths = $vdirs; kind = $kind; has_vb = $vb; evidence = $evidence -join '; ' }
    }
  }
}
$r.applications = $apps
if ($r.iis -and -not $appsParsed) { Add-Finding 'info' 'MEDIUM' 'Could not read the IIS site list' "Tried $cfgPath. With shared configuration, run this on a host that can read the shared folder, or list the apps by hand" }

# --- Machine keys -------------------------------------------------------------
$keyFiles = @()
$cfgFiles = foreach ($fw in 'Framework', 'Framework64') { foreach ($v in 'v2.0.50727', 'v4.0.30319') { foreach ($n in 'web.config', 'machine.config') { "$env:windir\Microsoft.NET\$fw\$v\Config\$n" } } }
$cfgFiles = @($cfgFiles) + @($apps | Where-Object physical_path | ForEach-Object { Join-Path $_.physical_path 'web.config' })
foreach ($f in $cfgFiles | Where-Object { Test-Path $_ }) {
  if ((Strip-XmlComments (Read-Text $f)) -match '<machineKey[^>]*(validationKey|decryptionKey)\s*=\s*"(?!AutoGenerate)[^"]+') { $keyFiles += $f }
}
$r.fixed_machine_keys_in = $keyFiles
if ($keyFiles.Count) { Add-Finding 'info' 'INFO' 'Machine keys are fixed in configuration' "Replace them if compromise is suspected; stolen keys keep working after patching. Files: $($keyFiles -join ', ')" }

# --- HTTP.sys protocols (IIS2Bleed needs HTTP/2 or HTTP/3) ------------------------
# HTTP/2 over TLS is on unless EnableHttp2Tls is 0; cleartext HTTP/2 and HTTP/3 only when set to 1.
$hp = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters' -ErrorAction SilentlyContinue
$httpsBindings = @(if ($cfgText) { $ah.sites.site | ForEach-Object { $_.bindings.binding } | Where-Object protocol -eq 'https' | ForEach-Object bindingInformation })
$r.http_sys = [ordered]@{ https_bindings = $httpsBindings; http2_tls = ($null -eq $hp.EnableHttp2Tls -or $hp.EnableHttp2Tls -ne 0); http2_cleartext = ($hp.EnableHttp2Cleartext -eq 1); http3 = ($hp.EnableHttp3 -eq 1) }
$h2 = ($httpsBindings.Count -and $r.http_sys.http2_tls) -or $r.http_sys.http2_cleartext -or $r.http_sys.http3
$r.http_sys.http2_or_http3_reachable = [bool]$h2
if ($h2 -and $keyFiles.Count -and $r.cve_2026_145705.state -in 'BELOW_FIXED_BUILD', 'NO_FIX_LISTED') {
  Add-Finding 'patch' 'HIGH' 'IIS2Bleed can read the fixed machine keys' "HTTP/2 or HTTP/3 is on and keys are fixed in $($keyFiles -join ', '). Install the Windows update (or turn HTTP/2 and HTTP/3 off), restart, then replace the keys: keys replaced before that can leak again"
}

# --- Compromise signals ---------------------------------------------------------
# The fake Edge update task, the Autohunt worm's tasks, and tasks that run MSBuild (how the Sorry ransomware starts).
$tasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object {
  $_.TaskName -match '^MicrosoftEdgeUpdateTask[0-9A-Fa-f]{4}$' -or $_.TaskName -in 'WinDefUpd', 'WinDefUpdBoot' -or
  ($_.Actions | Where-Object { $_.Execute -match '(^|\\)msbuild\.exe"?$' }) })
$r.suspicious_tasks = @($tasks | ForEach-Object { [pscustomobject]@{ name = $_.TaskName; path = $_.TaskPath; author = $_.Author; actions = (($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)".Trim() }) -join ' | ') } })
foreach ($t in $r.suspicious_tasks) { Add-Finding 'compromise' 'HIGH' "Scheduled task $($t.name)" $t.actions }

# Processes started by w3wp.exe. Compilers are normal when a page is first requested or has changed.
# XPath matching is case-sensitive, so list the spellings Windows uses.
$w3 = foreach ($b in 'C:\Windows\System32', 'C:\Windows\SysWOW64', 'c:\windows\system32', 'c:\windows\syswow64', 'C:\WINDOWS\system32', 'C:\WINDOWS\SysWOW64') { "$b\inetsrv\w3wp.exe" }
$ms = [int64]$Days * 86400000
function Get-Data($e) { $h = @{}; foreach ($d in ([xml]$e.ToXml()).Event.EventData.Data) { $h[$d.Name] = $d.'#text' }; $h }
$queryErrors = @()
function Query-Events($log, $xp) {
  try { @(Get-WinEvent -LogName $log -FilterXPath $xp -ErrorAction Stop) }
  catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { $script:queryErrors += "$log`: $($_.Exception.Message)" }; @() }
}
function Get-Oldest($log) { try { (Get-WinEvent -LogName $log -Oldest -MaxEvents 1 -ErrorAction Stop).TimeCreated } catch { $null } }
$children = @(); $sources = @(); $coverage = $null
$sysmonLog = 'Microsoft-Windows-Sysmon/Operational'
if (Get-WinEvent -ListLog $sysmonLog -ErrorAction SilentlyContinue) {
  $sources += 'Sysmon event 1'; $coverage = Get-Oldest $sysmonLog
  $xp = "*[System[EventID=1 and TimeCreated[timediff(@SystemTime) <= $ms]]] and *[EventData[" + (($w3 | ForEach-Object { "Data[@Name='ParentImage']='$_'" }) -join ' or ') + "]]"
  foreach ($e in Query-Events $sysmonLog $xp) {
    $h = Get-Data $e
    $children += [pscustomobject]@{ time = $e.TimeCreated.ToString('s'); image = $h.Image; user = $h.User; command_line = $h.CommandLine; log = 'sysmon'; paired = $false }
  }
}
# Use 4688 as well when it exists: a Sysmon config may not log process creation.
try { $any4688 = Get-WinEvent -LogName Security -FilterXPath '*[System[EventID=4688]]' -MaxEvents 1 -ErrorAction Stop } catch { $any4688 = $null }
if ($any4688) {
  $sources += 'Security event 4688'
  $old4688 = Get-Oldest 'Security'; if (-not $coverage -or ($old4688 -and $old4688 -lt $coverage)) { $coverage = $old4688 }
  $base = "*[System[EventID=4688 and TimeCreated[timediff(@SystemTime) <= $ms]]]"
  if ($build -ge 14393) {
    $xp = "$base and *[EventData[" + (($w3 | ForEach-Object { "Data[@Name='ParentProcessName']='$_'" }) -join ' or ') + "]]"
    foreach ($e in Query-Events 'Security' $xp) {
      $h = Get-Data $e
      $children += [pscustomobject]@{ time = $e.TimeCreated.ToString('s'); image = $h.NewProcessName; user = $h.SubjectUserName; command_line = $h.CommandLine; log = '4688'; paired = $false }
    }
  } else {
    # Server 2012 / 2012 R2 events have no parent name: match the creator's process id to a w3wp.exe start.
    $sources[-1] += ' (matched by process id; ids can be reused)'
    $xpW = "$base and *[EventData[" + (($w3 | ForEach-Object { "Data[@Name='NewProcessName']='$_'" }) -join ' or ') + "]]"
    $w3pids = @(Query-Events 'Security' $xpW | ForEach-Object { (Get-Data $_).NewProcessId } | Select-Object -Unique)
    # The event log rejects queries with too many expressions, so ask in batches.
    for ($i = 0; $i -lt $w3pids.Count; $i += 15) {
      $batch = $w3pids[$i..([Math]::Min($i + 14, $w3pids.Count - 1))]
      $xp = "$base and *[EventData[" + (($batch | ForEach-Object { "Data[@Name='ProcessId']='$_'" }) -join ' or ') + "]]"
      foreach ($e in Query-Events 'Security' $xp) {
        $h = Get-Data $e
        $children += [pscustomobject]@{ time = $e.TimeCreated.ToString('s'); image = $h.NewProcessName; user = $h.SubjectUserName; command_line = $h.CommandLine; log = '4688'; paired = $false }
      }
    }
  }
}
# With both logs on, one process start appears in each; keep one copy: a start from the other log, same program,
# within 5 seconds, with the same command line (or none logged). Attack scripts run several commands seconds apart,
# so matching on time and program alone would merge separate commands and lose their command lines.
if ($sources.Count -gt 1) {
  $kept = @()
  foreach ($c in $children | Sort-Object time) {
    $leaf = if ($c.image) { Split-Path $c.image -Leaf } else { '' }
    $dup = $kept | Where-Object { -not $_.paired -and $_.log -ne $c.log -and $_.image -and (Split-Path $_.image -Leaf) -eq $leaf -and
      [Math]::Abs(([datetime]$_.time - [datetime]$c.time).TotalSeconds) -le 5 -and
      (-not $_.command_line -or -not $c.command_line -or "$($_.command_line)".Trim() -eq "$($c.command_line)".Trim()) } | Select-Object -First 1
    if ($dup) { $dup.paired = $true; if (-not $dup.command_line -and $c.command_line) { $dup.command_line = $c.command_line } } else { $kept += $c }
  }
  $children = $kept
}
$source = if ($queryErrors.Count) { $null } elseif ($sources.Count) { $sources -join ' + ' } else { $null }
$r.process_log_errors = $queryErrors
$r.process_log_source = if ($source) { $source } elseif ($queryErrors.Count) { 'error reading logs' } else { 'none' }
$r.process_log_covers_from = if ($coverage) { $coverage.ToString('s') } else { $null }
$normal = 'csc.exe', 'vbc.exe', 'conhost.exe', 'cvtres.exe', 'werfault.exe'
# Sources rate shells and recon tools started by w3wp.exe as medium (some legacy apps shell out);
# a download tool started by w3wp.exe is how GodPotato arrives, so it is rated high.
$downloaders = 'certutil.exe', 'bitsadmin.exe', 'curl.exe'
$shells = 'cmd.exe', 'powershell.exe', 'pwsh.exe', 'whoami.exe', 'rundll32.exe', 'mshta.exe', 'net.exe', 'net1.exe', 'schtasks.exe', 'wscript.exe', 'cscript.exe', 'regsvr32.exe', 'bash.exe'
# How ransomware and the Autohunt worm were launched from w3wp.exe: rated high.
$payloads = 'msbuild.exe', 'notepad.exe', 'iis.exe', 'iisadmin.exe', 'iisadmin.exe.exe'
$classified = foreach ($c in $children) {
  $leaf = if ($c.image) { (Split-Path $c.image -Leaf).ToLower() } else { '(unknown)' }
  $kind = if ('csc.exe', 'vbc.exe' -contains $leaf) {
    if (-not $c.command_line) { 'compiler (command line not logged)' }
    elseif ($c.command_line -match 'Temporary ASP\.NET Files') { 'compiler (page compile)' } else { 'compiler, unusual command line' }
  } elseif ($normal -contains $leaf) { 'normal helper' } elseif ($downloaders -contains $leaf) { 'download tool' } elseif ($shells -contains $leaf) { 'shell or recon tool' } elseif ($payloads -contains $leaf) { 'payload launcher' } else { 'other' }
  [pscustomobject]@{ time = $c.time; process = $leaf; kind = $kind; user = $c.user; command_line = $c.command_line }
}
$classified = @($classified)
$r.w3wp_children = $classified
if ($queryErrors.Count) { Add-Finding 'info' 'MEDIUM' 'Process history could not be read' ($queryErrors -join '; ') }
elseif (-not $source) { Add-Finding 'info' 'MEDIUM' 'Process history not checked' 'No Sysmon or Security 4688 logging; hunt with your EDR, or enable logging for the future' }
elseif ($coverage -and $coverage -gt $since) { Add-Finding 'info' 'INFO' "Process logs only go back to $($coverage.ToString('s'))" "Asked for $Days days; earlier activity is not covered" }
foreach ($c in $classified | Where-Object kind -eq 'download tool') { Add-Finding 'compromise' 'HIGH' "w3wp.exe started $($c.process) at $($c.time)" $c.command_line }
foreach ($c in $classified | Where-Object kind -eq 'shell or recon tool') { Add-Finding 'compromise' 'MEDIUM' "w3wp.exe started $($c.process) at $($c.time)" "Some legacy apps do this; read the command line. $($c.command_line)" }
foreach ($c in $classified | Where-Object kind -eq 'compiler, unusual command line') { Add-Finding 'compromise' 'HIGH' "w3wp.exe started $($c.process) with an unusual command line at $($c.time)" $c.command_line }
foreach ($c in $classified | Where-Object kind -eq 'payload launcher') { Add-Finding 'compromise' 'HIGH' "w3wp.exe started $($c.process) at $($c.time)" "Used to launch ransomware and the Autohunt worm. $($c.command_line)" }
foreach ($c in $classified | Where-Object kind -eq 'other') { Add-Finding 'compromise' 'MEDIUM' "w3wp.exe started $($c.process) at $($c.time)" "Not a normal ASP.NET child; check it. $($c.command_line)" }
foreach ($c in $classified | Where-Object { $_.command_line -match 'NEMESIIS|__NEM_|KH-END|ENDNMSS|NMSXMARK' }) { Add-Finding 'compromise' 'HIGH' 'NemesIIS marker in a w3wp.exe child command line' $c.command_line }
foreach ($c in $classified | Where-Object { $_.command_line -match 'AutoGenKeys|findstr.*machineKey|appcmd.*machineKey' }) { Add-Finding 'compromise' 'HIGH' 'w3wp.exe child read the ASP.NET machine keys' "Replace the machine keys: stolen keys keep working after patching. $($c.command_line)" }
$vbcTimes = @($classified | Where-Object process -eq 'vbc.exe' | ForEach-Object time)
if ($vbcTimes.Count) {
  if ($appsParsed -and -not ($apps | Where-Object { $_.has_vb -or $_.kind -like 'unknown*' })) { Add-Finding 'compromise' 'HIGH' "w3wp.exe started vbc.exe $($vbcTimes.Count) time(s) but no VB.NET code was found" "Times: $($vbcTimes -join ', ')" }
  else { Add-Finding 'info' 'INFO' "w3wp.exe started vbc.exe $($vbcTimes.Count) time(s); the server has VB.NET code" "Normal after a deploy, page change or first request; check these times against your change log: $($vbcTimes -join ', ')" }
}

# Marker strings inside compiled ASP.NET assemblies.
$tempDirs = foreach ($fw in 'Framework', 'Framework64') { foreach ($v in 'v2.0.50727', 'v4.0.30319') { "$env:windir\Microsoft.NET\$fw\$v\Temporary ASP.NET Files" } }
$tempDirs = @($tempDirs) + @($apps | Where-Object physical_path | ForEach-Object {
  $m = [regex]::Match((Strip-XmlComments (Read-Text (Join-Path $_.physical_path 'web.config'))), '<compilation[^>]*tempDirectory\s*=\s*"([^"]+)"')
  if ($m.Success) { [Environment]::ExpandEnvironmentVariables($m.Groups[1].Value) } })
# Skip bin-folder shadow copies (assembly\dl3): they are the app's own DLLs, not page compiles.
$tmp = @(foreach ($d in $tempDirs | Select-Object -Unique) { Find-Files $d 8 @('*.dll') | Where-Object { $_.FullName -notmatch '\\assembly\\dl3\\' -and $_.Length -lt 20MB } })
# Code names are stored as plain text in an assembly, string literals as UTF-16, so search both.
$latin = [Text.Encoding]::GetEncoding(28591)
$markers = @(foreach ($m in 'NEMESIIS', '__NEM_') { $latin.GetString([Text.Encoding]::ASCII.GetBytes($m)); $latin.GetString([Text.Encoding]::Unicode.GetBytes($m)) })
$marked = @(foreach ($f in $tmp) {
  $text = try { $latin.GetString([IO.File]::ReadAllBytes($f.FullName)) } catch { '' }
  if ($markers | Where-Object { $text.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0 }) { $f.FullName }
})
$r.compiled_assemblies_scanned = $tmp.Count
$r.compiled_assemblies_with_marker = $marked
foreach ($m in $marked) { Add-Finding 'compromise' 'HIGH' 'NemesIIS marker string in a compiled ASP.NET assembly' $m }

# Attacker tooling named in public reporting.
$toolDirs = @("$env:windir\Temp", $env:ProgramData, "$env:SystemDrive\inetpub", "$env:SystemDrive\Users") + @($apps | ForEach-Object all_paths)
$tools = @(foreach ($d in $toolDirs | Where-Object { $_ } | Select-Object -Unique) {
  Find-Files $d 4 @('GodPotato*', 'Invoke-ConPtyShell*', '*NukeRAT*') | ForEach-Object FullName } ) | Select-Object -Unique
$cyg = @('C:\cygwin', 'C:\cygwin64') | Where-Object { Test-Path $_ }
$r.tool_files = @($tools) + @($cyg)
foreach ($t in $tools) { Add-Finding 'compromise' $(if ($t -match 'GodPotato') { 'HIGH' } else { 'MEDIUM' }) 'Attacker tool on disk' $t }
foreach ($c in $cyg) { Add-Finding 'compromise' 'MEDIUM' 'Cygwin installed' "$c (reported in post-exploitation; confirm it is expected)" }

# --- Verdict --------------------------------------------------------------------
$classic = @($apps | Where-Object kind -like 'classic ASP.NET (affected*')
$unknownApps = @($apps | Where-Object kind -like 'unknown*')
function Get-Verdict($p) { if ($appsParsed -and -not $classic.Count -and -not $unknownApps.Count) { 'NO_CLASSIC_ASPNET_FOUND' } else { $p.state } }
# IIS2Bleed is in HTTP.sys, so it applies whatever the applications are.
$r.patch_verdict = [ordered]@{ 'CVE-2026-142748' = Get-Verdict $r.cve_2026_142748; 'CVE-2026-105519' = Get-Verdict $r.cve_2026_105519; 'CVE-2026-145705' = $r.cve_2026_145705.state }
$comp = @($r.findings | Where-Object category -eq 'compromise')
$r.compromise_verdict = if ($comp | Where-Object severity -eq 'HIGH') { 'SIGNALS_FOUND' } elseif ($comp.Count) { 'REVIEW' } elseif (-not $source) { 'NOT_CHECKED' } else { 'NONE_FOUND' }

if ($Json) { $r | ConvertTo-Json -Depth 5; exit }

"Host            $($r.host)"
"Windows         $($r.os) (build $build.$ubr)"
"IIS / .NET      $($r.iis) / .NET Framework $($r.dotnet) (release $rel)"
"Last restart    $($r.last_boot)$(if ($pending) { '  (restart pending)' })"
"CVE-2026-142748 $($r.cve_2026_142748.state) $($r.cve_2026_142748.kb) $($r.cve_2026_142748.installed_on)"
"CVE-2026-105519 $($r.cve_2026_105519.state) $($r.cve_2026_105519.kb) $(if ($r.cve_2026_105519.fixed_build) { "fixed in $($r.cve_2026_105519.fixed_build)" })"
"CVE-2026-145705 $($r.cve_2026_145705.state) $($r.cve_2026_145705.kb) $(if ($r.cve_2026_145705.fixed_build) { "fixed in $($r.cve_2026_145705.fixed_build)" })"
"HTTP/2 or 3     $(if ($h2) { 'reachable' } else { 'not reachable' }) (HTTPS bindings: $($httpsBindings.Count))"
"Process logs    $($r.process_log_source)$(if ($coverage) { ", from $($coverage.ToString('s'))" })"
""
"Applications"
if ($apps) { $apps | ForEach-Object { "  $($_.site)$($_.path)  [$($_.pool), $($_.pool_runtime)]  $($_.kind)  $($_.evidence)" } } else { "  none found" }
""
"w3wp.exe started (last $Days days)"
if ($classified) { $classified | Group-Object process, kind | ForEach-Object { "  $($_.Name)  x$($_.Count)" } } else { "  nothing logged" }
""
"Findings"
if ($r.findings) { $r.findings | ForEach-Object { "  [$($_.severity)] $($_.what)"; if ($_.detail) { "         $($_.detail)" } } } else { "  none" }
""
"PATCH:      CVE-2026-142748 $($r.patch_verdict['CVE-2026-142748']); CVE-2026-105519 $($r.patch_verdict['CVE-2026-105519']); CVE-2026-145705 $($r.patch_verdict['CVE-2026-145705'])"
"COMPROMISE: $($r.compromise_verdict)"
