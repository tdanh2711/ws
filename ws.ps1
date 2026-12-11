# ws.ps1 - read-only Windows quick survey: security posture and signs of compromise.
# Run in PowerShell "Run as Administrator":
#   [Net.ServicePointManager]::SecurityProtocol=3072; irm tdanh2711.github.io/ws | iex
# Windows 7 / PowerShell 2.0:
#   [Net.ServicePointManager]::SecurityProtocol=3072; iex (New-Object Net.WebClient).DownloadString('https://tdanh2711.github.io/ws/')
# It only reads. It saves one copy of the report in %TEMP% unless $WsNoSave=1 is set first.
# Signature checks open files; an antivirus with real-time protection scans them and may quarantine what it finds.
# To skip them (no file is opened), set $WsNoSig=1 first:  $WsNoSig=1; irm tdanh2711.github.io/ws | iex
# $WsDrop='\\server\share\folder' also writes an encrypted copy (.wsr) of the report into that folder. Only the holder of the
# private key that matches $WsKey below can read it: a random AES-256-CBC key and an HMAC-SHA256 key, wrapped with RSA-OAEP.
& {
#region common
$WsVer = '2026.12.12-2'
$ErrorActionPreference = 'SilentlyContinue'
$WsT0 = Get-Date
$WsOut = New-Object System.Collections.ArrayList
$WsWarn = New-Object System.Collections.ArrayList
$WsSigCache = @{}
$WsProcCache = $null
function wsL([string]$s) { [void]$WsOut.Add($s) }
function wsH([string]$t) { wsL ''; wsL ('==== ' + $t + ' ====') }
function wsW([string]$s) { [void]$WsWarn.Add($s); wsL ('  [!] ' + $s) }
function wsM([string]$s, [int]$n = 220) {
  if (-not $s) { return '' }
  $s = $s -replace '[\r\n\t]+', ' '
  $s = $s -replace '(?i)\b(pass(word|wd)?|pwd|token|secret|api_?key)\b\s*[:=]\s*\S+', '$1_masked'
  $s = $s -replace '[\w.+-]+@([\w-]+\.)+[a-zA-Z]{2,}', '***@mail'
  $s = $s.Replace([string][char]0xA0, '<NBSP>')
  if ($s.Length -gt $n) { $s = $s.Substring(0, $n) + '...' }
  $s
}
function wsD($d) { if ($d) { try { ([datetime]$d).ToString('yyyy-MM-dd HH:mm') } catch { [string]$d } } else { '-' } }
function wsWmiD($o, $v) { if ($v) { try { $o.ConvertToDateTime($v).ToString('yyyy-MM-dd HH:mm') } catch { '-' } } else { '-' } }
function wsUW([string]$p) { ($p -match '(?i)\\(ProgramData|AppData|Temp|Users\\Public|Downloads|RECYCLER[^\\]*|\$Recycle\.Bin|Perflogs)\\') -and ($p -notmatch '(?i)\\ProgramData\\Microsoft\\Windows Defender\\Platform\\|\\AppData\\Local\\Microsoft\\OneDrive\\') }
function wsExe([string]$cmd) {
  if (-not $cmd) { return '' }
  $c = [Environment]::ExpandEnvironmentVariables($cmd.Trim())
  if ($c.StartsWith('"')) { return $c.Substring(1, ($c.IndexOf('"', 1) - 1)) }
  if ($c -match '^(.+?\.(exe|com|bat|cmd|ps1|vbs|js|dll|scr))(\s|$|,)') { return $Matches[1] }
  ($c -split ' ')[0]
}
function wsSig([string]$p) {
  if (-not $p) { return '-' }
  if ($WsNoSig) { return 'not checked' }
  if ($WsSigCache.ContainsKey($p)) { return $WsSigCache[$p] }
  $r = 'missing'
  if (Test-Path -LiteralPath $p -PathType Leaf) {
    $s = Get-AuthenticodeSignature -FilePath $p
    $r = [string]$s.Status
    if ($s.SignerCertificate) { $r += ':' + ($s.SignerCertificate.Subject -replace '^CN="?([^,"]+).*$', '$1') }
  }
  $WsSigCache[$p] = $r
  $r
}
function wsProcs {
  if ($null -eq $WsProcCache) {
    $h = @{}
    foreach ($p in @(Get-WmiObject Win32_Process)) { $h[[int]$p.ProcessId] = $p }
    Set-Variable -Name WsProcCache -Value $h -Scope 1
  }
  $WsProcCache
}
function wsTail([string]$f, [int]$n) {
  try {
    $fs = New-Object IO.FileStream($f, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite,Delete')
    if ($fs.Length -gt 4MB) { [void]$fs.Seek($fs.Length - 4MB, [IO.SeekOrigin]::Begin) }
    $br = New-Object IO.BinaryReader($fs); $b = $br.ReadBytes(4MB); $br.Close()
    $all = if ($b.Length -gt 3 -and $b[1] -eq 0 -and $b[3] -eq 0) { [Text.Encoding]::Unicode.GetString($b) } else { [Text.Encoding]::UTF8.GetString($b) }
    $l = @($all -split "`r?`n" | Where-Object { $_.Trim() }); if ($l.Count -gt $n) { $l = $l[($l.Count - $n)..($l.Count - 1)] }; $l
  } catch { @('cannot read: ' + $_.Exception.Message) }
}
$profiles = @(Get-ChildItem 'C:\Users' -Force | Where-Object { $_.PSIsContainer -and ([int]$_.Attributes -band 1024) -eq 0 } | ForEach-Object { $_.FullName })
$WsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
wsL ('ws.ps1 ' + $WsVer + '  read-only Windows survey  ' + (Get-Date).ToString('yyyy-MM-dd HH:mm:ss zzz'))
if (-not $WsAdmin) { wsW 'Not running as Administrator: many checks below will be empty or partial.' }
#endregion
#region s1-system
wsH '1. SYSTEM'
$os = Get-WmiObject Win32_OperatingSystem; $cs = Get-WmiObject Win32_ComputerSystem
wsL ('Host {0}   domain/workgroup {1}   user {2}\{3}' -f $env:COMPUTERNAME, $cs.Domain, $env:USERDOMAIN, $env:USERNAME)
wsL ('OS {0} {1} build {2}   installed {3}   last boot {4}' -f $os.Caption, $os.OSArchitecture, $os.BuildNumber, (wsWmiD $os $os.InstallDate), (wsWmiD $os $os.LastBootUpTime))
wsL ('Hardware {0} {1}   RAM {2} GB   PowerShell {3}' -f $cs.Manufacturer, $cs.Model, [math]::Round($cs.TotalPhysicalMemory / 1GB, 1), $PSVersionTable.PSVersion)
foreach ($d in @(Get-WmiObject Win32_LogicalDisk -Filter 'DriveType=3 OR DriveType=2')) {
  if ($d.Size) { wsL ('Disk {0} {1}  {2} GB, free {3} GB ({4}%)  type {5}' -f $d.DeviceID, $d.VolumeName, [math]::Round($d.Size / 1GB), [math]::Round($d.FreeSpace / 1GB), [math]::Round(100 * $d.FreeSpace / $d.Size), $d.DriveType) }
  if ($d.Size -and ($d.FreeSpace / $d.Size) -lt 0.1) { wsW ('Disk ' + $d.DeviceID + ' has less than 10% free') }
}
foreach ($n in @(Get-WmiObject Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True')) {
  wsL ('NIC {0}  MAC {1}  IP {2}  GW {3}  DNS {4}  DHCP {5}' -f $n.Description, $n.MACAddress, ($n.IPAddress -join ','), ($n.DefaultIPGateway -join ','), ($n.DNSServerSearchOrder -join ','), $n.DHCPEnabled)
}
wsL 'Installed programs (newest first):'
$apps = @()
foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*') {
  $apps += @(Get-ItemProperty $k | Where-Object { $_.DisplayName -and -not $_.SystemComponent -and -not $_.ParentKeyName })
}
foreach ($a in @($apps | Sort-Object InstallDate -Descending | Select-Object DisplayName, DisplayVersion, Publisher, InstallDate -Unique)) {
  wsL ('  {0} | {1} | {2} | {3}' -f $a.InstallDate, $a.DisplayName, $a.DisplayVersion, $a.Publisher)
}
#endregion
#region s2-protection
wsH '2. PROTECTION'
$fwp = 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy'
foreach ($p in @(@('Domain', 'DomainProfile'), @('Private', 'StandardProfile'), @('Public', 'PublicProfile'))) {
  $loc = (Get-ItemProperty ($fwp + '\' + $p[1])).EnableFirewall
  $gpo = (Get-ItemProperty ('HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\' + $p[1])).EnableFirewall
  $on = if ($null -ne $gpo) { $gpo } else { $loc }
  wsL ('Firewall {0}: {1}{2}' -f $p[0], $(if ($on -eq 1) { 'ON' } else { 'OFF' }), $(if ($null -ne $gpo) { ' (set by policy)' } else { '' }))
  if ($on -ne 1) { wsW ('Windows Firewall is OFF for the ' + $p[0] + ' profile') }
}
if (Get-Command Get-MpComputerStatus) {
  $mp = Get-MpComputerStatus
  if ($mp) {
    wsL ('Defender: service {0}, antivirus {1}, real-time {2}, signatures {3}, quick scan {4}, full scan {5}, engine {6}' -f $mp.AMServiceEnabled, $mp.AntivirusEnabled, $mp.RealTimeProtectionEnabled, (wsD $mp.AntivirusSignatureLastUpdated), (wsD $mp.QuickScanEndTime), (wsD $mp.FullScanEndTime), $mp.AMProductVersion)
    if (-not $mp.RealTimeProtectionEnabled) { wsW 'Defender real-time protection is OFF (fine only if another antivirus is active)' }
    if ($mp.AntivirusSignatureLastUpdated -and $mp.AntivirusSignatureLastUpdated -lt (Get-Date).AddDays(-7)) { wsW 'Defender signatures are older than 7 days' }
    $pref = Get-MpPreference
    foreach ($x in @($pref.ExclusionPath) + @($pref.ExclusionProcess) + @($pref.ExclusionExtension)) { if ($x) { wsL ('  Defender exclusion: ' + $x) } }
    # one line per threat and file: newest time, how many times
    foreach ($g in @(Get-MpThreatDetection | Sort-Object InitialDetectionTime -Descending | Group-Object { [string]$_.ThreatID + '|' + (($_.Resources) -join ' ; ') } | Select-Object -First 12)) {
      $t = $g.Group[0]; $nm = (Get-MpThreat | Where-Object { $_.ThreatID -eq $t.ThreatID } | Select-Object -First 1).ThreatName
      wsW ('Defender detection {0} {1} action {2} x{3}: {4}' -f (wsD $t.InitialDetectionTime), $nm, $t.ThreatStatusID, $g.Count, (wsM (($t.Resources) -join ' ; ') 200))
    }
  }
} else { wsL 'Defender cmdlets not available (older Windows)' }
$am = 'HKLM:\SOFTWARE\Microsoft\Microsoft Antimalware'
if (Test-Path $am) {
  $rtp = (Get-ItemProperty ($am + '\Real-Time Protection')).DisableRealtimeMonitoring
  $su = Get-ItemProperty ($am + '\Signature Updates'); $sd = $null
  if ($su.SignaturesLastUpdated -is [byte[]]) { try { $sd = [datetime]::FromFileTime([BitConverter]::ToInt64($su.SignaturesLastUpdated, 0)) } catch { } }
  wsL ('Microsoft Antimalware (SCEP/MSE): real-time {0}, signatures {1} {2}' -f $(if ($rtp -eq 1) { 'OFF' } else { 'on' }), $su.AVSignatureVersion, (wsD $sd))
  if ($rtp -eq 1) { wsW 'Microsoft Antimalware real-time protection is OFF' }
  if ($sd -and $sd -lt (Get-Date).AddDays(-7)) { wsW ('Microsoft Antimalware signatures are from ' + (wsD $sd) + ' (older than 7 days)') }
  foreach ($k in 'Paths', 'Processes', 'Extensions') {
    $ex = Get-Item ($am + '\Exclusions\' + $k)
    if ($ex) { foreach ($v in @($ex.GetValueNames())) { if ($v) { wsL ('  Antimalware exclusion (' + $k + '): ' + $v) } } }
  }
}
$avRx = '(?i)WinDefend|MsMpSvc|Microsoft Antimalware|Security Essentials|ekrn|ESET|\bavp\b|Kaspersky|Bkav|Symantec|SepMasterService|McAfee|mfemms|Sophos|Avast Antivirus|\bAVG\b|Trend Micro|ntrtscan|Bitdefender|vsserv|CylanceSvc|SentinelAgent|CSFalconService|MBAMService|Malwarebytes|360rp|ZhuDongFangYu|Panda|F-Secure|Norton|WRSVC|Webroot'
$avs = @(Get-WmiObject Win32_Service | Where-Object { ($_.Name + ' ' + $_.DisplayName) -match $avRx })
foreach ($v in $avs) { wsL ('Antivirus service: {0} ({1}) [{2}/{3}]' -f $v.DisplayName, $v.Name, $v.State, $v.StartMode) }
if (-not @($avs | Where-Object { $_.State -eq 'Running' }).Count) { wsW 'No running antivirus service found' }
foreach ($av in @(Get-WmiObject -Namespace root\SecurityCenter2 -Class AntiVirusProduct)) {
  $st = [int]$av.productState
  wsL ('Antivirus registered: {0}  state 0x{1:X6} ({2}, {3})' -f $av.displayName, $st, $(if ($st -band 0x1000) { 'on' } else { 'off' }), $(if ($st -band 0x10) { 'outdated' } else { 'up to date' }))
}
$hf = @(Get-WmiObject Win32_QuickFixEngineering | ForEach-Object { $d = $null; try { $d = [datetime]$_.InstalledOn } catch { }; New-Object PSObject -Property @{Id = $_.HotFixID; D = $d } } | Sort-Object D -Descending)
wsL ('Updates installed: {0}; newest: {1}' -f $hf.Count, (($hf | Select-Object -First 4 | ForEach-Object { $_.Id + ' ' + (wsD $_.D) }) -join ', '))
if ($hf.Count -and $hf[0].D -and $hf[0].D -lt (Get-Date).AddDays(-90)) { wsW ('Newest Windows update is from ' + (wsD $hf[0].D) + ' (older than 90 days)') }
$wu = Get-WmiObject Win32_Service -Filter "Name='wuauserv'"
wsL ('Windows Update service: ' + $wu.StartMode + ' / ' + $wu.State); if ($wu.StartMode -eq 'Disabled') { wsW 'Windows Update service is disabled' }
$smb1 = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters').SMB1
if (Get-Command Get-SmbServerConfiguration) { $smb1 = [int](Get-SmbServerConfiguration).EnableSMB1Protocol }
wsL ('SMBv1 server: ' + $(if ($smb1 -eq 0) { 'off' } else { 'ON' })); if ($smb1 -ne 0) { wsW 'SMBv1 is enabled (WannaCry-era protocol)' }
$ts = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
$rdp = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
wsL ('Remote Desktop: {0}, port {1}, NLA {2}' -f $(if ($ts.fDenyTSConnections -eq 0) { 'ENABLED' } else { 'disabled' }), $rdp.PortNumber, $rdp.UserAuthentication)
if ($ts.fDenyTSConnections -eq 0 -and $rdp.UserAuthentication -ne 1) { wsW 'Remote Desktop is enabled without Network Level Authentication' }
foreach ($u in @(Get-WmiObject Win32_UserAccount -Filter 'LocalAccount=True')) {
  wsL ('Local user {0}  disabled {1}  password expires {2}  locked {3}' -f $u.Name, $u.Disabled, $u.PasswordExpires, $u.Lockout)
  if ($u.SID -match '-501$' -and -not $u.Disabled) { wsW 'Guest account is enabled' }
}
$ag = Get-WmiObject Win32_Group -Filter "LocalAccount=True AND SID='S-1-5-32-544'"
if ($ag) {
  $mem = @(([ADSI]('WinNT://./' + $ag.Name + ',group')).psbase.Invoke('Members') | ForEach-Object { ([ADSI]$_).InvokeGet('AdsPath') -replace '^WinNT://', '' })
  wsL ('Administrators group: ' + ($mem -join ', '))
}
#endregion
#region s3-logs
wsH '3. LOGS AND AUDIT (how far back an incident can be traced)'
foreach ($ln in 'Security', 'System', 'Application', 'Windows PowerShell', 'Microsoft-Windows-PowerShell/Operational', 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational', 'Microsoft-Windows-Sysmon/Operational') {
  $l = Get-WinEvent -ListLog $ln
  if (-not $l) { wsL ('Log ' + $ln + ': not present'); continue }
  $old = (Get-WinEvent -LogName $ln -Oldest -MaxEvents 1).TimeCreated
  $days = if ($old) { [math]::Round(((Get-Date) - $old).TotalDays, 1) } else { 0 }
  wsL ('Log {0}: max {1} MB, {2} records, oldest {3} ({4} days), mode {5}, enabled {6}' -f $ln, [math]::Round($l.MaximumSizeInBytes / 1MB), $l.RecordCount, (wsD $old), $days, $l.LogMode, $l.IsEnabled)
  if ($ln -eq 'Security' -and $days -lt 30) { wsW ('Security log keeps only ' + $days + ' days') }
  if ($old -and $days -lt 1) {
    $top = @(Get-WinEvent -LogName $ln -MaxEvents 3000 | Group-Object Id | Sort-Object Count -Descending | Select-Object -First 4 | ForEach-Object { 'event ' + $_.Name + ' x' + $_.Count })
    wsL ('  what fills it (last 3000 events): ' + ($top -join ', '))
  }
}
foreach ($a in @(@('Logon', '{0CCE9215-69AE-11D9-BED3-505054503030}'), @('Process creation', '{0CCE922B-69AE-11D9-BED3-505054503030}'))) {
  $o = @(auditpol /get /subcategory:$($a[1]) 2>$null | Where-Object { $_ -match '\S' }) | Select-Object -Last 1
  wsL ('Audit {0}: {1}' -f $a[0], (([string]$o).Trim() -replace '\s{2,}', ' = '))
}
$cl = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit').ProcessCreationIncludeCmdLine_Enabled
$sb = (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging').EnableScriptBlockLogging
wsL ('Command line in 4688: {0}; PowerShell script block logging: {1}' -f [int]$cl, [int]$sb)
# Newest Security events only (at most 20000 or 60 s), read without message text: a filtered query scans the whole log, which takes
# minutes on a large or flooded log.
$fail = @{}; $rdp = @{}; $nf = 0; $nr = 0; $since = $null; $t3 = Get-Date
try {
  $sq = New-Object Diagnostics.Eventing.Reader.EventLogQuery('Security', [Diagnostics.Eventing.Reader.PathType]'LogName')
  $sq.ReverseDirection = $true
  $sr = New-Object Diagnostics.Eventing.Reader.EventLogReader($sq)
  while ($nr -lt 20000 -and ((Get-Date) - $t3).TotalSeconds -lt 60) {
    $e = $sr.ReadEvent(); if (-not $e) { break }
    $nr++; $since = $e.TimeCreated
    if ($e.Id -eq 4625) { $nf++; $k = [string]$e.Properties[5].Value + ' | ' + $e.Properties[19].Value; $fail[$k] = 1 + $fail[$k] }
    elseif ($e.Id -eq 4624 -and [string]$e.Properties[8].Value -eq '10') { $k = [string]$e.Properties[5].Value + ' | ' + $e.Properties[18].Value; $rdp[$k] = 1 + $rdp[$k] }
    $e.Dispose()
  }
  $sr.Dispose()
} catch { wsL ('Security log could not be read: ' + $_.Exception.Message) }
wsL ('Newest {0} Security events read, back to {1}:' -f $nr, (wsD $since))
wsL ('Failed logons (4625): {0} (account | source | count):' -f $nf)
foreach ($g in @($fail.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 15)) { wsL ('  ' + $g.Name + ' | ' + $g.Value) }
if ($nf -ge 100) { wsW ($nf.ToString() + ' failed logons since ' + (wsD $since)) }
wsL 'Remote Desktop logons (4624 type 10) (account | source | count):'
foreach ($g in @($rdp.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 15)) { wsL ('  ' + $g.Name + ' | ' + $g.Value) }
#endregion
#region s4-remote
wsH '4. SESSIONS AND REMOTE-ACCESS TOOLS'
wsL 'Logged-on sessions (quser):'
foreach ($q in @(quser 2>&1)) { wsL ('  ' + $q) }
$rt = 'AnyDesk|UltraViewer|TeamViewer|Chrome Remote|remoting_host|RustDesk|ScreenConnect|ConnectWise|Splashtop|Radmin|VNC|LogMeIn|AeroAdmin|Ammyy|DWAgent|MeshAgent|Atera|NinjaRMM|ToDesk|Sunlogin|SimpleHelp|Supremo|ZohoAssist|Parsec|NoMachine|GoToAssist|BeyondTrust|Kaseya|Action1|Level\.io'
foreach ($s in @(Get-WmiObject Win32_Service | Where-Object { ($_.Name + ' ' + $_.DisplayName + ' ' + $_.PathName) -match $rt })) {
  wsL ('Remote tool service: {0} [{1}/{2}] {3}' -f $s.DisplayName, $s.State, $s.StartMode, (wsM $s.PathName 150))
  if ($s.State -eq 'Running') { wsW ('Remote-access service running: ' + $s.DisplayName) }
}
foreach ($p in @((wsProcs).Values | Where-Object { ($_.Name + ' ' + $_.ExecutablePath) -match $rt })) { wsL ('Remote tool process: PID {0} {1}' -f $p.ProcessId, $p.ExecutablePath) }
$logs = @('C:\ProgramData\AnyDesk\connection_trace.txt', (${env:ProgramFiles(x86)} + '\UltraViewer\ConnectionLog.log'), ($env:ProgramFiles + '\TeamViewer\Connections_incoming.txt'), (${env:ProgramFiles(x86)} + '\TeamViewer\Connections_incoming.txt'))
foreach ($pf in $profiles) { $logs += ($pf + '\AppData\Roaming\AnyDesk\connection_trace.txt'); $logs += ($pf + '\AppData\Roaming\UltraViewer\Connection_IN_Log.txt') }
foreach ($f in $logs) {
  if (Test-Path -LiteralPath $f) { wsL ('Last connections in ' + $f + $(if ($f -match 'AnyDesk') { ' (times are UTC)' } else { '' }) + ':'); foreach ($x in (wsTail $f 15)) { wsL ('  ' + (wsM $x 200)) } }
}
foreach ($e in @(Get-WinEvent -FilterHashtable @{LogName = 'Application'; ProviderName = 'chromoting' } -MaxEvents 8)) { wsL ('Chrome Remote Desktop {0}: {1}' -f (wsD $e.TimeCreated), (wsM $e.Message 160)) }
foreach ($e in @(Get-WinEvent -FilterHashtable @{LogName = 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational'; Id = 1149 } -MaxEvents 10)) {
  wsL ('RDP connection {0}: user {1} from {2}' -f (wsD $e.TimeCreated), $e.Properties[0].Value, $e.Properties[2].Value)
}
#endregion
#region s5-autostart
wsH '5. PROGRAMS THAT START BY THEMSELVES'
$runKeys = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce')
foreach ($sid in @(Get-ChildItem 'Registry::HKEY_USERS' | Where-Object { $_.PSChildName -notmatch '_Classes$' } | ForEach-Object { $_.PSChildName })) {
  $runKeys += ('Registry::HKEY_USERS\' + $sid + '\Software\Microsoft\Windows\CurrentVersion\Run'); $runKeys += ('Registry::HKEY_USERS\' + $sid + '\Software\Microsoft\Windows\CurrentVersion\RunOnce')
}
foreach ($k in $runKeys) {
  $item = Get-ItemProperty $k
  if (-not $item) { continue }
  foreach ($pr in @($item.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' })) {
    $exe = wsExe ([string]$pr.Value)
    wsL ('Run {0} | {1} = {2} | {3}' -f ($k -replace '^.*::|^HKLM:\\SOFTWARE\\', ''), $pr.Name, (wsM ([string]$pr.Value) 180), (wsSig $exe))
    if (wsUW $exe) { wsW ('Autostart from a user-writable folder: ' + $pr.Name + ' -> ' + $exe) }
  }
}
$wl = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
wsL ('Winlogon Shell={0}  Userinit={1}' -f $wl.Shell, $wl.Userinit)
if ($wl.Shell -notmatch '^explorer\.exe$' -or $wl.Userinit -notmatch '^C:\\Windows\\system32\\userinit\.exe,?$') { wsW 'Winlogon Shell/Userinit is not the default' }
foreach ($ife in @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' | Where-Object { (Get-ItemProperty $_.PSPath).Debugger })) {
  wsW ('Debugger hijack on ' + $ife.PSChildName + ': ' + (Get-ItemProperty $ife.PSPath).Debugger)
}
foreach ($dir in @('C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp') + @($profiles | ForEach-Object { $_ + '\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup' })) {
  foreach ($f in @(Get-ChildItem -LiteralPath $dir -Force | Where-Object { $_.Name -ne 'desktop.ini' })) { wsL ('Startup folder: {0} (created {1})' -f $f.FullName, (wsD $f.CreationTime)) }
}
wsL 'Scheduled tasks outside \Microsoft\:'
try {
  $sch = New-Object -ComObject Schedule.Service; $sch.Connect()
  $todo = New-Object System.Collections.Stack; $todo.Push($sch.GetFolder('\'))
  while ($todo.Count) {
    $fo = $todo.Pop()
    foreach ($sub in @($fo.GetFolders(0))) { if ($sub.Path -notlike '\Microsoft*') { $todo.Push($sub) } }
    foreach ($t in @($fo.GetTasks(1))) {
      $acts = @(); foreach ($a in @($t.Definition.Actions)) { if ($a.Type -eq 0) { $acts += ($a.Path + ' ' + $a.Arguments) } else { $acts += ('type ' + $a.Type) } }
      $act = $acts -join ' ; '
      wsL ('  {0} | enabled {1} | last {2} | user {3} | {4}' -f $t.Path, $t.Enabled, (wsD $t.LastRunTime), $t.Definition.Principal.UserId, (wsM $act 200))
      if ((wsUW (wsExe $act)) -or $act -match '(?i)-enc|frombase64|mshta|regsvr32|rundll32.*http|bitsadmin|certutil.*-url') { wsW ('Suspicious scheduled task: ' + $t.Path) }
    }
  }
} catch { wsL ('  cannot read tasks: ' + $_.Exception.Message) }
wsL 'Services not from C:\Windows (name | state/start | account | path | signature):'
foreach ($s in @(Get-WmiObject Win32_Service | Where-Object { $_.PathName -and $_.PathName -notmatch '(?i)^"?C:\\Windows\\' } | Sort-Object Name)) {
  $exe = wsExe $s.PathName
  wsL ('  {0} | {1}/{2} | {3} | {4} | {5}' -f $s.Name, $s.State, $s.StartMode, $s.StartName, (wsM $s.PathName 160), (wsSig $exe))
  if (wsUW $exe) { wsW ('Service runs from a user-writable folder: ' + $s.Name + ' -> ' + $exe) }
}
foreach ($c in @(Get-WmiObject -Namespace root\subscription -Class __EventConsumer | Where-Object { $_.__CLASS -match 'CommandLine|ActiveScript' })) {
  wsW ('WMI persistence {0} {1}: {2}' -f $c.__CLASS, $c.Name, (wsM ([string]$c.CommandLineTemplate + [string]$c.ScriptFileName) 160))
}
#endregion
#region s6-processes
wsH '6. RUNNING PROGRAMS OUTSIDE C:\Windows (path | signature | processes PID<parent | command line of the first)'
foreach ($g in @((wsProcs).Values | Where-Object { $_.ExecutablePath -and $_.ExecutablePath -notmatch '(?i)^C:\\Windows\\' } | Group-Object ExecutablePath | Sort-Object Name)) {
  $path = $g.Name; $sig = wsSig $path; $first = $g.Group[0]
  $pids = (@($g.Group | Select-Object -First 6 | ForEach-Object { [string]$_.ProcessId + '<' + $_.ParentProcessId }) -join ' ') + $(if ($g.Count -gt 6) { ' +' + ($g.Count - 6) } else { '' })
  wsL ('{0} | {1} | {2} | {3}' -f $path, $sig, $pids, (wsM $first.CommandLine 160))
  if (wsUW $path) {
    $dir = Split-Path $path
    $bad = @(); $orig = $null
    if (-not $WsNoSig) {
      $bad = @(Get-ChildItem -LiteralPath $dir -Force -Filter *.dll | Where-Object { (wsSig $_.FullName) -notlike 'Valid*' } | ForEach-Object { $_.Name })
      $orig = (Get-Item -LiteralPath $path).VersionInfo.OriginalFilename
    }
    if ($path -match '(?i)\\AppData\\Local\\Apps\\2\.0\\') { wsL '    (ClickOnce application: installed per user by design)' }
    else { wsW ('Program running from a user-writable folder (' + $sig + '): ' + $path) }
    if ($bad.Count -and $sig -like 'Valid*') { wsW ('Possible DLL side-loading: signed ' + (Split-Path $path -Leaf) + ' next to unsigned ' + ($bad -join ', ')) }
    if ($orig -and ($orig -replace '\.mui$', '') -ne (Split-Path $path -Leaf)) { wsL ('    original file name of this exe: ' + $orig) }
  }
}
#endregion
#region s7-network
wsH '7. NETWORK'
$procs = wsProcs
function wsPN($procId) { $x = $procs[[int]$procId]; if ($x) { if ($x.ExecutablePath) { $x.ExecutablePath } else { $x.Name } } else { 'pid ' + $procId } }
function wsPriv([string]$a) { $a -match '^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|0\.0\.0\.0|\[?::|\[?fe80|\*)' }
$ns = @(netstat -ano | Where-Object { $_ -match '^\s*TCP' } | ForEach-Object { $c = ($_.Trim() -split '\s+'); New-Object PSObject -Property @{L = $c[1]; R = $c[2]; S = $c[3]; P = $c[4] } })
wsL 'Listening TCP ports (address | program):'
foreach ($g in @($ns | Where-Object { $_.S -eq 'LISTENING' } | Sort-Object { [int](($_.L -split ':')[-1]) } -Unique)) { wsL ('  {0} | {1}' -f $g.L, (wsPN $g.P)) }
$lp = @{}; foreach ($x in @($ns | Where-Object { $_.S -eq 'LISTENING' })) { $lp[($x.L -split ':')[-1]] = 1 }
$live = @($ns | Where-Object { $_.S -ne 'LISTENING' -and $_.S -ne 'TIME_WAIT' -and $_.R -notmatch '^(127\.|\[::1\])' })
$in = @($live | Where-Object { $lp.ContainsKey(($_.L -split ':')[-1]) -and $_.S -eq 'ESTABLISHED' })
wsL 'Incoming connections to listening ports (port | program | count | from):'
foreach ($g in @($in | Group-Object { ($_.L -split ':')[-1] + ' | ' + (wsPN $_.P) } | Sort-Object Count -Descending)) {
  $src = @($g.Group | ForEach-Object { $_.R -replace ':\d+$', '' } | Group-Object | Sort-Object Count -Descending)
  $pubIn = @($src | Where-Object { -not (wsPriv $_.Name) } | ForEach-Object { $_.Name })
  wsL ('  {0} | {1} | {2} addresses: {3}{4}' -f $g.Name, $g.Count, $src.Count, ((@($src | Select-Object -First 8 | ForEach-Object { $_.Name + 'x' + $_.Count })) -join ' '), $(if ($src.Count -gt 8) { ' ...' } else { '' }))
  if ($pubIn.Count) { wsL ('    from the internet: ' + ($pubIn -join ' ')) }
}
wsL 'Other connections (state | local | remote | program):'
foreach ($c in @($live | Where-Object { $in -notcontains $_ } | Sort-Object S, R)) {
  $pub = -not (wsPriv (($c.R -replace ':\d+$', '')))
  wsL ('  {0} | {1} | {2}{3} | {4}' -f $c.S, $c.L, $c.R, $(if ($pub) { ' (internet)' } else { '' }), (wsPN $c.P))
  if ($c.S -eq 'SYN_SENT') { wsW ('Repeated or failed outgoing connection attempt (SYN_SENT) to ' + $c.R + ' by ' + (wsPN $c.P)) }
  elseif ($pub -and (wsUW (wsPN $c.P))) { wsW ('Program in a user-writable folder talks to the internet: ' + (wsPN $c.P) + ' -> ' + $c.R) }
}
wsL 'Shares (name | path | who has access):'
foreach ($sh in @(Get-WmiObject Win32_Share)) {
  $acl = @()
  $ss = Get-WmiObject Win32_LogicalShareSecuritySetting -Filter ("Name='" + ($sh.Name -replace "'", "\'") + "'")
  if ($ss) {
    foreach ($ace in @($ss.GetSecurityDescriptor().Descriptor.DACL)) {
      $r = switch ($ace.AccessMask) { 2032127 { 'Full' } 1245631 { 'Change' } 1179817 { 'Read' } default { [string]$ace.AccessMask } }
      $who = if ($ace.Trustee.Domain) { $ace.Trustee.Domain + '\' + $ace.Trustee.Name } else { $ace.Trustee.Name }
      $acl += ($who + ':' + $r)
      if ($ace.Trustee.SIDString -eq 'S-1-1-0' -and $r -ne 'Read' -and $ace.AceType -eq 0) { wsW ('Share ' + $sh.Name + ' gives Everyone ' + $r) }
    }
  }
  wsL ('  {0} | {1} | {2}' -f $sh.Name, $sh.Path, ($acl -join ', '))
}
wsL 'Drives this machine maps (net use):'; foreach ($x in @(net use 2>&1 | Where-Object { $_ -match '\\\\' })) { wsL ('  ' + $x.Trim()) }
wsL 'Machines connected to this machine''s shares (net session):'; foreach ($x in @(net session 2>&1 | Where-Object { $_ -match '^\\\\' })) { wsL ('  ' + ($x -replace '\s+', ' ').Trim()) }
foreach ($x in @(Get-Content "$env:SystemRoot\System32\drivers\etc\hosts" | Where-Object { $_ -match '^\s*[^#\s]' })) { wsL ('hosts file entry: ' + $x.Trim()) }
#endregion
#region s8-hunt
wsH '8. HIDDEN ITEMS AND DLL SIDE-LOADING HUNT'
$fso = New-Object -ComObject Scripting.FileSystemObject
$normal = '^(\$Recycle\.Bin|System Volume Information|pagefile\.sys|hiberfil\.sys|swapfile\.sys|DumpStack\.log(\.tmp)?|Recovery|Boot|bootmgr|BOOTNXT|BOOTSECT\.BAK|Config\.Msi|MSOCache|Documents and Settings|ProgramData|\$WinREAgent|\$SysReset|\$Windows\.~(BT|WS)|\$GetCurrent|OneDriveTemp|\$AV_ASW|PerfLogs|Intel|AMD|NVIDIA|Windows\.old)$'
foreach ($d in @(Get-WmiObject Win32_LogicalDisk -Filter 'DriveType=3 OR DriveType=2')) {
  $root = $fso.GetFolder($d.DeviceID + '\'); if (-not $root) { continue }
  $items = @(); foreach ($x in $root.SubFolders) { $items += $x }; foreach ($x in $root.Files) { $items += $x }
  foreach ($x in $items) {
    $n = [string]$x.Name; $hid = ($x.Attributes -band 6) -ne 0
    $odd = $n -match '(?i)^RECYCLER|^autorun\.in[fi]$|\.lnk$' -or $n.Trim().Length -eq 0 -or $n.IndexOf([char]0xA0) -ge 0
    if (($hid -and $n -notmatch $normal) -or $odd) {
      $line = 'Drive root {0}\{1}  attr {2}  created {3}' -f $d.DeviceID, (wsM $n 80), $x.Attributes, (wsD $x.DateCreated)
      if ($odd) { wsW ($line + '  <- typical of USB-spreading malware (fake recycle bin, blank-named folder, autorun, shortcut lure)') } else { wsL $line }
    }
  }
}
foreach ($x in @(Get-ChildItem 'C:\ProgramData' -Force | Where-Object { $_.PSIsContainer -and ($_.Attributes -band 2) -and ([int]$_.Attributes -band 1024) -eq 0 })) { wsL ('Hidden folder in ProgramData: {0} (created {1})' -f $x.FullName, (wsD $x.CreationTime)) }
$roots = @('C:\ProgramData', 'C:\Users\Public', 'C:\Windows\Temp') + @($profiles | ForEach-Object { $_ + '\AppData\Roaming'; $_ + '\AppData\Local' })
$skip = '(?i)\\(Microsoft|Packages|Google\\Chrome\\User Data|Mozilla\\Firefox\\Profiles|Package Cache|WindowsApps|assembly|NVIDIA Corporation)$'
$q = New-Object System.Collections.Queue; foreach ($r in $roots) { if (-not $WsNoSig -and (Test-Path -LiteralPath $r)) { $q.Enqueue(@($r, 0)) } }
$seen = 0; $found = 0; $WsT8 = Get-Date
while ($q.Count -and ((Get-Date) - $WsT8).TotalSeconds -lt 180 -and $seen -lt 30000) {
  $it = $q.Dequeue(); $dir = $it[0]; $seen++
  try { $files = [IO.Directory]::GetFiles($dir) } catch { continue }
  $exes = @($files | Where-Object { $_ -match '(?i)\.exe$' }); $dlls = @($files | Where-Object { $_ -match '(?i)\.dll$' })
  if ($exes.Count -and $dlls.Count -and $files.Count -le 40) {
    $sexe = @($exes | Where-Object { (wsSig $_) -like 'Valid*' }); $udll = @($dlls | Where-Object { (wsSig $_) -notlike 'Valid*' })
    if ($sexe.Count -and $udll.Count -and $found -lt 30) {
      $found++
      wsW ('Signed program next to unsigned DLL in ' + $dir + ': ' + (($sexe | ForEach-Object { Split-Path $_ -Leaf }) -join ',') + ' + ' + (($udll | ForEach-Object { Split-Path $_ -Leaf }) -join ','))
    }
  }
  if ($it[1] -lt 3) { try { foreach ($s in [IO.Directory]::GetDirectories($dir)) { if ($s -notmatch $skip -and ([int]([IO.File]::GetAttributes($s)) -band 1024) -eq 0) { $q.Enqueue(@($s, ($it[1] + 1))) } } } catch { } }
}
if ($WsNoSig) { wsL 'Side-loading hunt skipped: signatures are not checked ($WsNoSig is set)' }
else { wsL ('Side-loading hunt: {0} folders checked{1}' -f $seen, $(if ($q.Count) { ' (stopped early: time or size limit)' } else { '' })) }
#endregion
#region s9-worm
wsH '9. FILE-RENAMING WORM TRACES (original hidden as v<name>, empty v*.ico markers; names and attributes only)'
$wr = @('C:\Users'); foreach ($d in @(Get-WmiObject Win32_LogicalDisk -Filter 'DriveType=3 OR DriveType=2')) { if ($d.DeviceID -ne 'C:') { $wr += ($d.DeviceID + '\') } }
$wskip = '(?i)^[A-Z]:\\(Windows|Program Files( \(x86\))?|ProgramData|\$Recycle\.Bin|System Volume Information)$|\\AppData\\Local\\(Microsoft|Packages|Temp)$|\\node_modules$|\\\.git$'
$wq = New-Object System.Collections.Queue; foreach ($r in $wr) { if (Test-Path -LiteralPath $r) { $wq.Enqueue(@($r, 0)) } }
$wn = 0; $wren = 0; $wico = 0; $wnew = $null; $wmk = $null; $wdirs = New-Object System.Collections.ArrayList; $wt = Get-Date
while ($wq.Count -and ((Get-Date) - $wt).TotalSeconds -lt 90 -and $wn -lt 30000) {
  $it = $wq.Dequeue(); $dir = $it[0]; $wn++
  try { $fs = (New-Object IO.DirectoryInfo($dir)).GetFiles() } catch { continue }
  # a renamed file keeps the original's creation time (renamed after it); a marker is created by the worm (when it ran)
  $r1 = 0; $i1 = 0; $ex = @(); $dn = $null; $dm = $null
  foreach ($f in $fs) {
    $n = $f.Name
    if ($n.Length -gt 1 -and $n.StartsWith('v')) {
      if ($n.EndsWith('.ico') -and $f.Length -eq 0) { $i1++; if ($null -eq $dm -or $f.CreationTime -gt $dm) { $dm = $f.CreationTime } }
      elseif (([int]$f.Attributes -band 6) -eq 6) { $r1++; if ($ex.Count -lt 3) { $ex += $n }; if ($null -eq $dn -or $f.CreationTime -gt $dn) { $dn = $f.CreationTime } }
    }
  }
  if ($r1 -or $i1) {
    $wren += $r1; $wico += $i1
    if ($dn -and ($null -eq $wnew -or $dn -gt $wnew)) { $wnew = $dn }; if ($dm -and ($null -eq $wmk -or $dm -gt $wmk)) { $wmk = $dm }
    if ($wdirs.Count -lt 10) { [void]$wdirs.Add(('  {0}: {1} hidden+system v-files {2} (originals up to {3}), {4} empty v*.ico (newest {5})' -f $dir, $r1, (wsM ($ex -join ', ') 110), (wsD $dn), $i1, (wsD $dm))) }
  }
  if ($it[1] -lt 6) { try { foreach ($s in [IO.Directory]::GetDirectories($dir)) { if ($s -notmatch $wskip -and ([int]([IO.File]::GetAttributes($s)) -band 1024) -eq 0) { $wq.Enqueue(@($s, ($it[1] + 1))) } } } catch { } }
}
foreach ($x in $wdirs) { wsL $x }
if ($wren -or $wico) { wsW ('Traces of a file-renaming worm (Grenam/VRENAME type): ' + $wren + ' hidden+system files named v<name>, ' + $wico + ' empty v*.ico markers; renamed originals created up to ' + (wsD $wnew) + ' (renamed after that), newest marker ' + (wsD $wmk) + ' (old ones can come with copied data)') }
wsL ('Worm trace scan: {0} folders under C:\Users and the other local drives{1}' -f $wn, $(if ($wq.Count) { ' (stopped early: time or size limit)' } else { '' }))
#endregion
#region s10-personal
wsH '10. PERSONAL USE (games, emulators, video, cracks, VPN, crypto, proxyware): installed, folders, shortcuts, running, run history'
$WsCats = @(
  @('crack/hack', 'classmeow|cheat ?engine|defender ?control|(?<![a-z])dcontrol|kmspico|kmseldi|autokms|kms ?auto|autopico|(?<![a-z])aact(?![a-z])|(?<![a-z])oinstall|(?<![a-z])crack|(?<![a-z-])keygen|samfw|3utools|3ujailbreak|aio[ _-]?tools'),
  @('game', 'league ?of ?legends|leagueclient|riot ?(client|games|vanguard)|crossfire|cfgame|fifa|fc ?online|garena|maple ?story|nexon|dragonica|vo ?lam|jxonline|zingplay|warcraft|(?<![a-z])war3|(?<![a-z])mame(32)?(?![a-z])|red ?alert|(?<![a-z])steam(\.exe|apps|(?![a-z]))|epic ?games|pubg|roblox|minecraft|audition(?! ?cc)|gunny|pikachu|battlefield|play ?together|genshin|valorant|free ?fire'),
  @('android emulator', 'ldplayer|dnplayer|ldmulti|leidian|ld9box|ldvbox|bluestacks|hd-player|mumu|(?<![a-z])nemu|noxplayer|(?<![a-z])nox\.exe|(?<![a-z])memu|gameloop|androidemulator'),
  @('video/streaming', 'youwee|capcut|jianying|premiere|tiktok ?live|tiktok\.exe|obs64|obs32|obs[ -]studio|streamlabs|voice ?studio|yt-?dlp|4k ?video ?downloader'),
  @('VPN', 'urban ?-?vpn|cloudflare warp|warp-svc|protonvpn|proton vpn|1clickvpn|rav ?vpn|psiphon|ultrasurf|hotspot ?shield'),
  @('crypto', 'metamask|ronin wallet|trust wallet|xmrig|nicehash|(?<![a-z])miner\.exe'),
  @('proxyware/adware', 'infatica|honeygain|peer2profit|packetstream|earnapp|pawns|pc ?app ?store|pcappstore|reasonlabs|iobit'),
  @('torrent/download', 'utorrent|bittorrent|qbittorrent|idman|internet download manager')
)
$pu = @{}
function wsPU([string]$label, [string]$text, [string]$src) {
  foreach ($c in $WsCats) {
    if ($text -match $c[1]) {
      if (-not $pu.ContainsKey($c[0])) { $pu[$c[0]] = New-Object System.Collections.ArrayList }
      $k = (wsM $label 80) + ' | ' + $src
      if (-not $pu[$c[0]].Contains($k)) { [void]$pu[$c[0]].Add($k) }
      return
    }
  }
}
$uk = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')
foreach ($u in @(Get-ChildItem Registry::HKEY_USERS)) { $uk += ('Registry::' + $u.Name + '\Software\Microsoft\Windows\CurrentVersion\Uninstall\*') }
foreach ($k in $uk) { foreach ($a in @(Get-ItemProperty $k)) { if ($a.DisplayName) { wsPU $a.DisplayName $a.DisplayName ('installed ' + $a.InstallDate) } } }
$pd = @('C:\', $env:ProgramFiles, ${env:ProgramFiles(x86)}, 'C:\ProgramData', 'C:\Users\Public\Desktop')
foreach ($p in $profiles) { $pd += ($p + '\Desktop'); $pd += ($p + '\AppData\Local'); $pd += ($p + '\AppData\Roaming'); $pd += ($p + '\AppData\Local\Programs') }
foreach ($p in $pd) { if ($p -and (Test-Path -LiteralPath $p)) { foreach ($x in @(Get-ChildItem -LiteralPath $p -Force)) { wsPU $x.FullName $x.Name ('changed ' + (wsD $x.LastWriteTime)) } } }
foreach ($x in @((wsProcs).Values)) { wsPU ([string]$x.ExecutablePath + ' ' + $x.Name) ([string]$x.Name + ' ' + $x.ExecutablePath) 'RUNNING NOW' }
foreach ($x in @(Get-WmiObject Win32_Service)) { wsPU $x.DisplayName ($x.Name + ' ' + $x.DisplayName + ' ' + $x.PathName) ('service ' + $x.State + '/' + $x.StartMode) }
foreach ($f in @(Get-ChildItem ($env:SystemRoot + '\Prefetch') -Filter *.pf -Force)) { $n = $f.Name -replace '-[0-9A-F]{8}\.pf$', ''; wsPU $n $n ('ran, last ' + (wsD $f.LastWriteTime) + ', first seen ' + (wsD $f.CreationTime)) }
$any = $false
foreach ($c in $WsCats) {
  if (-not $pu.ContainsKey($c[0])) { continue }
  $any = $true; $l = $pu[$c[0]]
  wsW ('Personal-use software (' + $c[0] + '): ' + $l.Count + ' trace(s), see section 10')
  foreach ($x in @($l | Select-Object -First 12)) { wsL ('    ' + $x) }
  if ($l.Count -gt 12) { wsL ('    ... ' + ($l.Count - 12) + ' more') }
}
if (-not $any) { wsL 'No known game, emulator, crack, VPN, crypto, proxyware or torrent trace.' }
$acc = @{}; $since = (Get-Date).AddDays(-30)
foreach ($e in @(Get-WinEvent -FilterHashtable @{LogName = 'Application'; ProviderName = 'chromoting'; StartTime = $since } -MaxEvents 3000)) {
  $m = [string]$e.Message; if (-not $m) { $m = (@($e.Properties | ForEach-Object { $_.Value }) -join ' ') }
  if ($m -match '([\w.+-]{2})[\w.+-]*@([\w.-]+)') {
    $a = $Matches[1] + '***@' + $Matches[2]; $ip = ''; if ($m -match 'ip=\W*(\d{1,3}(\.\d{1,3}){3})') { $ip = $Matches[1] }
    if (-not $acc.ContainsKey($a)) { $acc[$a] = @(0, $e.TimeCreated, @{}) }
    $acc[$a][0]++; if ($e.TimeCreated -gt $acc[$a][1]) { $acc[$a][1] = $e.TimeCreated }; if ($ip) { $acc[$a][2][$ip] = 1 }
  }
}
foreach ($a in $acc.Keys) {
  wsW ('Chrome Remote Desktop used in the last 30 days by ' + $a + ': ' + $acc[$a][0] + ' events, last ' + (wsD $acc[$a][1]) + ', from ' + ((@($acc[$a][2].Keys) | Select-Object -First 5) -join ','))
}
$days = @{}
function wsDay($t) { $days[$t.ToString('MM-dd')] = 1; $days[$t.ToString('MM-dd') + '/' + $t.Hour] = 1 }
foreach ($e in @(Get-WinEvent -FilterHashtable @{LogName = 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'; Id = 21, 22, 25; StartTime = $since } -MaxEvents 5000)) { wsDay $e.TimeCreated }
foreach ($e in @(Get-WinEvent -FilterHashtable @{LogName = 'System'; Id = 1, 12, 42; StartTime = $since } -MaxEvents 5000 | Where-Object { $_.Id -ne 1 -or $_.ProviderName -match 'Power-Troubleshooter' })) { wsDay $e.TimeCreated }
# Security logons (interactive, unlock, remote, cached) and unlocks, newest first, at most 30000 events or 40 s
$nr = 0; $back = $null; $t3 = Get-Date
try {
  $sq = New-Object Diagnostics.Eventing.Reader.EventLogQuery('Security', [Diagnostics.Eventing.Reader.PathType]'LogName'); $sq.ReverseDirection = $true
  $sr = New-Object Diagnostics.Eventing.Reader.EventLogReader($sq)
  while ($nr -lt 30000 -and ((Get-Date) - $t3).TotalSeconds -lt 40) {
    $e = $sr.ReadEvent(); if (-not $e) { break }
    $nr++; $back = $e.TimeCreated; if ($back -lt $since) { $e.Dispose(); break }
    if ($e.Id -eq 4801 -or ($e.Id -eq 4624 -and @(2, 7, 10, 11) -contains [int]$e.Properties[8].Value -and [string]$e.Properties[5].Value -notmatch '^(DWM-|UMFD-)')) { wsDay $back }
    $e.Dispose()
  }
  $sr.Dispose()
} catch { }
$line = ''; for ($h = 0; $h -lt 24; $h++) { $n = @($days.Keys | Where-Object { $_ -like ('*/' + $h) }).Count; $line += ('{0:D2}h:{1} ' -f $h, $n) }
wsL ('Logon, unlock, session and wake events, last 30 days (Security read back to ' + (wsD $back) + '; a machine left logged on shows few): ' + @($days.Keys | Where-Object { $_ -notlike '*/*' }).Count + ' days with activity. Days with activity in each hour:')
wsL ('  ' + $line.Trim())
#endregion
#region s11-db
wsH '11. DATABASES: engines, ports and security settings read from configuration files (no database login)'
$dbs = @(Get-WmiObject Win32_Service | Where-Object { ($_.Name + ' ' + $_.PathName) -match '(?i)postgres|pg_ctl|sqlservr|MSSQL\$|MSSQLSERVER|oracle|tnslsnr|mysqld|mariadb|mongod|fbserver|fbguard|firebird|db2sys|sybase|dataserver|redis-server|informix|elasticsearch|SQLANYs|dbsrv\d' })
foreach ($s in $dbs) { wsL ('Database service: {0} [{1}/{2}] as {3} | {4}' -f $s.Name, $s.State, $s.StartMode, $s.StartName, (wsM $s.PathName 170)) }
$dpr = @{}; foreach ($p in @(Get-Process)) { $dpr[$p.Id] = $p.ProcessName }
foreach ($l in @(netstat -ano)) {
  if ($l -match '^\s*TCP\s+(\S+):(\d+)\s+\S+\s+LISTENING\s+(\d+)') {
    $la = $Matches[1]; $lp = $Matches[2]; $li = [int]$Matches[3]
    if ($lp -match '^(1433|1434|1521|1522|1526|2483|2484|3050|3306|3307|5432|5433|5444|6379|9200|27017|50000|2638|5984|9042|8086|11211)$') { wsL ('Database port listening: {0}:{1} | {2}' -f $la, $lp, $dpr[$li]) }
  }
}
if (-not $dbs.Count) { wsL 'No database service found.' }
function wsKV($file, $keys) {
  $h = @{}
  foreach ($l in @(Get-Content -LiteralPath $file)) {
    if ($l -match "^\s*([A-Za-z_.-]+)\s*[=:]\s*('[^']*'|`"[^`"]*`"|[^#;\s]+)") { $k = $Matches[1].ToLower() -replace '-', '_'; if ($keys -contains $k) { $h[$k] = $Matches[2].Trim("'").Trim('"') } }
    elseif ($l -match '^\s*([A-Za-z_.-]+)\s*$') { $k = $Matches[1].ToLower() -replace '-', '_'; if ($keys -contains $k) { $h[$k] = 'on' } }
  }
  $h
}
# PostgreSQL: data folder from the service command line; pg_hba.conf rules and chosen postgresql.conf keys
foreach ($s in @($dbs | Where-Object { $_.PathName -match '(?i)pg_ctl' })) {
  if ($s.PathName -match '(?i)-D\s+("([^"]+)"|(\S+))') { $dd = ($Matches[2] + $Matches[3]) -replace '/', '\' } else { continue }
  $pk = @('listen_addresses', 'port', 'ssl', 'password_encryption', 'log_connections', 'log_disconnections', 'wal_level', 'archive_mode', 'archive_command', 'max_wal_senders', 'primary_conninfo', 'hba_file')
  $cf = wsKV (Join-Path $dd 'postgresql.conf') $pk; $af = wsKV (Join-Path $dd 'postgresql.auto.conf') $pk; foreach ($k in $af.Keys) { $cf[$k] = $af[$k] }
  wsL ('PostgreSQL {0} ({1}), data {2}' -f (Get-Content -LiteralPath (Join-Path $dd 'PG_VERSION') | Select-Object -First 1), $s.Name, $dd)
  if (-not (Test-Path -LiteralPath (Join-Path $dd 'postgresql.conf'))) { wsL '  configuration files not readable with this account'; continue }
  foreach ($k in $pk) { $v = $cf[$k]; if ($k -eq 'primary_conninfo' -and $v) { $v = $v -replace '(?i)password\s*=\s*\S+', 'password=***' }; wsL ('  {0} = {1}' -f $k, $(if ($v) { wsM $v 150 } else { '(default)' })) }
  $hf = if ($cf['hba_file']) { $cf['hba_file'] -replace '/', '\' } else { Join-Path $dd 'pg_hba.conf' }
  $ssl = $cf['ssl'] -match '^(on|true|1)$'; $wide = $false
  wsL '  pg_hba.conf rules, first match wins (type | database | user | address | method):'
  $prev = @()
  foreach ($l in @(Get-Content -LiteralPath $hf | Where-Object { $_ -match '^\s*(host|hostssl|hostnossl|local)\s' } | Select-Object -First 40)) {
    $f = @($l.Trim() -split '\s+'); $sh = $false
    foreach ($q in $prev) { if (($q[0] -eq $f[0] -or $q[0] -eq 'host') -and ($q[1] -eq $f[1] -or ($q[1] -eq 'all' -and $f[1] -ne 'replication')) -and ($q[2] -eq $f[2] -or $q[2] -eq 'all') -and ($q[3] -eq $f[3] -or ($q[3] -match '^(0\.0\.0\.0/0|all)$' -and $f[3] -notmatch ':'))) { $sh = $true; break } }
    wsL ('    ' + ($f -join ' | ') + $(if ($sh) { '   (never used: an earlier line matches first)' } else { '' }))
    if ($f[0] -eq 'local' -or $sh) { continue }
    $prev += , $f
    $a = $f[3]; $m = @($f | Where-Object { $_ -match '^(trust|reject|md5|password|scram-sha-256|gss|sspi|ident|peer|ldap|radius|cert|pam|bsd)$' })[0]
    if ($a -notmatch '^(127\.|::1)') { $wide = $true }
    if ($m -eq 'trust' -and $f[1] -eq 'replication') { wsW ('PostgreSQL ' + $dd + ': from ' + $a + ' anyone can copy the whole database (pg_basebackup) as ' + $f[2] + ' with no password (trust)') }
    elseif ($m -eq 'trust') { wsW ('PostgreSQL ' + $dd + ': pg_hba lets ' + $a + ' log in as ' + $f[2] + ' to ' + $f[1] + ' with no password (trust)') }
    elseif ($m -eq 'password') { wsW ('PostgreSQL ' + $dd + ': pg_hba sends passwords in clear text from ' + $a) }
    elseif ($a -match '^(0\.0\.0\.0/0|::/0|all|\*)$') { wsW ('PostgreSQL ' + $dd + ': pg_hba accepts ' + $f[1] + '/' + $f[2] + ' from any address (' + $a + ', ' + $m + ')') }
  }
  if ($wide -and -not $ssl) { wsW ('PostgreSQL ' + $dd + ': network logins allowed but ssl is off, so queries and data cross the network unencrypted') }
}
# SQL Server: per instance from the registry (login mode, TCP, encryption, login audit, version)
foreach ($r in @('HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Microsoft SQL Server')) {
  $in = Get-ItemProperty "$r\Instance Names\SQL"; if (-not $in) { continue }
  foreach ($p in @($in.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' })) {
    $b = "$r\" + $p.Value; $st = Get-ItemProperty "$b\Setup"; $ms = Get-ItemProperty "$b\MSSQLServer"
    $tc = Get-ItemProperty "$b\MSSQLServer\SuperSocketNetLib\Tcp"; $ia = Get-ItemProperty "$b\MSSQLServer\SuperSocketNetLib\Tcp\IPAll"; $nl = Get-ItemProperty "$b\MSSQLServer\SuperSocketNetLib"
    $lm = @{ 1 = 'Windows only'; 2 = 'Windows and SQL logins (sa possible)' }[[int]$ms.LoginMode]; $au = @('none', 'success only', 'failures only', 'success and failures')[[int]$ms.AuditLevel]
    $pv = if ($st.PatchLevel) { $st.PatchLevel } else { $st.Version }
    wsL ('SQL Server {0} ({1}) {2} {3}: logins {4}; TCP {5} port {6}{7}; force encryption {8}; login audit {9}' -f $p.Name, $p.Value, $pv, $st.Edition, $lm, $(if ($tc.Enabled -eq 1) { 'on' } else { 'off' }), $ia.TcpPort, $(if ($ia.TcpDynamicPorts) { ' dynamic ' + $ia.TcpDynamicPorts } else { '' }), $nl.ForceEncryption, $au)
    if ([int](([string]$st.Version -split '\.')[0]) -le 13 -and $st.Version) { wsW ('SQL Server ' + $p.Name + ' version ' + $st.Version + ' is out of Microsoft support (2016 and older)') }
    if ($pv -match '^(16\.0\.1000|15\.0\.2000|14\.0\.1000|13\.0\.1601|12\.0\.2000|11\.0\.2100)\.') { wsW ('SQL Server ' + $p.Name + ' ' + $pv + ' is the release build with no update installed') }
    if ($ms.LoginMode -eq 2 -and $tc.Enabled -eq 1) { wsW ('SQL Server ' + $p.Name + ' accepts SQL logins (such as sa) over the network; check sa is disabled or has a strong password') }
  }
}
# Oracle, MySQL/MariaDB, MongoDB: homes and chosen configuration lines, password lines dropped
foreach ($k in @(Get-ChildItem 'HKLM:\SOFTWARE\ORACLE', 'HKLM:\SOFTWARE\WOW6432Node\ORACLE' | Where-Object { $_.PSChildName -match '^KEY_' })) {
  $o = Get-ItemProperty $k.PSPath; wsL ('Oracle home {0}: {1}, SID {2}' -f $k.PSChildName, $o.ORACLE_HOME, $o.ORACLE_SID)
  if ($k.PSChildName -match '(?i)(8|9|10|11|12)[igc]') { wsW ('Oracle ' + $k.PSChildName + ' looks like an old release out of support') }
  foreach ($f in @('listener.ora', 'sqlnet.ora')) { foreach ($l in @(Get-Content -LiteralPath ($o.ORACLE_HOME + '\network\admin\' + $f) | Where-Object { $_ -match '\S' -and $_ -notmatch '^\s*#' -and $_ -notmatch '(?i)passw' } | Select-Object -First 25)) { wsL ('  ' + $f + ': ' + (wsM $l.Trim() 150)) } }
}
foreach ($s in @($dbs | Where-Object { $_.PathName -match '(?i)mysqld|mariadb|mongod' })) {
  if ($s.PathName -match '(?i)(--defaults-file|--config|-f)[= ]"?([^"]+?\.(ini|cnf|cfg|conf))') { $cp = $Matches[2] } else { continue }
  $kv = wsKV $cp @('bind_address', 'port', 'skip_networking', 'skip_grant_tables', 'local_infile', 'secure_file_priv', 'require_secure_transport', 'bindip', 'authorization', 'datadir', 'dbpath')
  wsL ('  ' + $cp + ': ' + (($kv.Keys | Sort-Object | ForEach-Object { $_ + '=' + $kv[$_] }) -join '; '))
  if ($kv.ContainsKey('skip_grant_tables')) { wsW ('MySQL ' + $s.Name + ' runs with skip-grant-tables: no password is checked') }
  if ($s.PathName -match '(?i)mongod' -and $kv['authorization'] -ne 'enabled') { wsW ('MongoDB ' + $s.Name + ' has no authorization enabled in its configuration') }
}
#endregion
#region finish
wsH 'SUMMARY OF WARNINGS'
if ($WsWarn.Count) { foreach ($w in $WsWarn) { wsL (' - ' + $w) } } else { wsL ' (none)' }
wsL ('Finished in ' + [int]((Get-Date) - $WsT0).TotalSeconds + ' s. A warning is a lead to check, not proof of infection.')
if (-not $WsNoSave) {
  $f = Join-Path $env:TEMP ('ws-' + $env:COMPUTERNAME + '-' + (Get-Date).ToString('yyyyMMdd-HHmmss') + '.txt')
  $WsOut | Out-File -FilePath $f -Encoding UTF8
  wsL ('Report saved: ' + $f)
}
if ($WsDrop) {
  try {
    $WsKey = '<RSAKeyValue><Modulus>2Evw2/gLrVsjd6SORFHLI83x1RbmAEYcaF3YO+Tj7BQlnKvfP0vcRgkEdua1MEBpQ1HiBkgvYAQ5eU21dYtSJWprxscRhQBz18sngiNn6EYwqxpRKvmrTAoQWAX4fpJHt1iwMTw394bkTPRbHiJdvmfEFAxqKGudVUdu4JAcqrn7Cf9TeXlvvI496leUaE9tqKhMQcVwth7u67RjlzAkxcynqXk4s1Jgyl2xQVVgoYDzxZBS66YQ48aZscopEG0W090QujO3c+6NL0ORalsSudS9KhOYmJ7ZvpxALLM70gHCZ/SOFGXD5+/yGXW60ybhxaffrcDv4NjB5QD4LLxiP+IUTbuBU5USCW7kT/nZCkX8rSDImBy3lpi0N9xzvSNPo9Ds2YX0IPe5+ZomMohvgWXQedJuAvdJMCbCksmclluJH48B5kbNUicQ5fMh+RBd4G7TDPg42nLkuUuul4TQ6N4ENywmLV/XpN0vIoBjGLRzFHrCIdRkPWRGCGiLcxNn</Modulus><Exponent>AQAB</Exponent></RSAKeyValue>'
    $pb = [Text.Encoding]::UTF8.GetBytes(((@($WsOut) | ForEach-Object { [string]$_ }) -join "`r`n"))
    $ms = New-Object IO.MemoryStream
    $gz = New-Object IO.Compression.GZipStream($ms, [IO.Compression.CompressionMode]::Compress)
    $gz.Write($pb, 0, $pb.Length); $gz.Close(); $z = $ms.ToArray()
    $k = New-Object byte[] 64; (New-Object Security.Cryptography.RNGCryptoServiceProvider).GetBytes($k)
    $aes = New-Object Security.Cryptography.RijndaelManaged
    $aes.BlockSize = 128; $aes.KeySize = 256; $aes.Mode = 'CBC'; $aes.Padding = 'PKCS7'; $aes.Key = [byte[]]$k[0..31]; $aes.GenerateIV()
    $ct = $aes.CreateEncryptor().TransformFinalBlock($z, 0, $z.Length)
    $rsa = New-Object Security.Cryptography.RSACryptoServiceProvider; $rsa.FromXmlString($WsKey); $ek = $rsa.Encrypt($k, $true)
    $b = New-Object IO.MemoryStream
    foreach ($a in @([Text.Encoding]::ASCII.GetBytes('WSR1'), [byte[]]@([int][Math]::Floor($ek.Length / 256), ($ek.Length % 256)), $ek, $aes.IV, $ct)) { $b.Write($a, 0, $a.Length) }
    $h = New-Object Security.Cryptography.HMACSHA256; $h.Key = [byte[]]$k[32..63]; $mac = $h.ComputeHash($b.ToArray()); $b.Write($mac, 0, $mac.Length)
    $n = 'ws-' + (Get-Date).ToString('yyyyMMdd-HHmmss') + '-' + $env:COMPUTERNAME + '.wsr'
    if ($WsDrop -eq '-') { wsL ('Encrypted copy ' + $n + ': ' + [Convert]::ToBase64String($b.ToArray())) }
    else { $f = Join-Path $WsDrop $n; [IO.File]::WriteAllBytes($f, $b.ToArray()); wsL ('Encrypted copy saved: ' + $f) }
  } catch { wsL ('Encrypted copy NOT saved: ' + $_.Exception.Message) }
}
$WsOut
#endregion
}
