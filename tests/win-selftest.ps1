# C0F for Windows scenario test (new flow: questions, --unattended with an answers file, kit check first). Run in an elevated PowerShell:
#   powershell -ExecutionPolicy Bypass -File win-selftest.ps1 -Kit C:\k104\C0F-KIT [-Ram]
param([string]$Kit = 'C:\k104\C0F-KIT', [string]$Work = 'C:\c0f-t104', [switch]$Ram, [switch]$Fat)
if (-not (Test-Path (Join-Path $Kit 'c0f.exe'))) { "FAIL no kit: $Kit\c0f.exe not found"; 'RESULT: 1 failure(s)'; exit 1 }
$ErrorActionPreference = 'Continue'; $script:fails = 0
function T($name, $ok, $info = '') { if ($ok) { "PASS $name" } else { "FAIL $name  $info"; $script:fails++ } }
function Sha($p) { if ($p.Length -lt 255) { return (Get-FileHash -Algorithm SHA256 -LiteralPath $p).Hash.ToLower() }  # longer paths need the \\?\ prefix
  try { $f = [IO.File]::Open("\\?\$p", 'Open', 'Read', 'ReadWrite'); $h = ([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($f)) -replace '-','').ToLower(); $f.Close(); $h } catch { 'unreadable' } }
$c0f = Join-Path $Kit 'c0f.exe'; $z7 = Join-Path $Kit $(if ([Environment]::Is64BitOperatingSystem) {'bin\x64\7za.exe'} else {'bin\x86\7za.exe'})
$hostShort = ($env:COMPUTERNAME -split '\.')[0]
Remove-Item $Work -Recurse -Force -EA SilentlyContinue; New-Item -ItemType Directory $Work | Out-Null
function Conf($name, [string[]]$kv = @()) { $f = "$Work\$name.conf"; $l = @('memdump=N', "incident_id=ST-$name", "incident_name=selftest $name", 'collector=autotest', "output_folder=$Work\o-$name") + $kv; Set-Content -LiteralPath $f -Value $l -Encoding ASCII; $f }
function Run($exe, $conf) { (& $exe --unattended $conf 2>&1 | Out-String) }

# W01 CLI surface
$o = (& $c0f --version 2>&1 | Out-String); T 'W01 --version is 0.4.3' ($LASTEXITCODE -eq 0 -and $o -match '0\.4\.3') $o
$o = (& $c0f --help 2>&1 | Out-String); T 'W01 --help lists --unattended and --verify' ($LASTEXITCODE -eq 0 -and $o -match '--unattended' -and $o -match '--verify')
T 'W01 --help has no removed options (--yes, --password, --out, --no-ram)' ($o -notmatch '--yes|--password|--out |--no-ram')
& $c0f --bogus 2>&1 | Out-Null; T 'W01 unknown option exits 2' ($LASTEXITCODE -eq 2)
& $c0f --yes 2>&1 | Out-Null; T 'W01 removed option --yes exits 2' ($LASTEXITCODE -eq 2)
$o = (& $c0f --unattended "$Work\nonexistent.conf" 2>&1 | Out-String); T 'W01 missing answers file exits 2 with a clear message' ($LASTEXITCODE -eq 2 -and $o -match 'not found')
$cf = Conf 'bk' @('bogus_key=1', 'dry_run=Y'); $o = Run $c0f $cf; T 'W01 unknown key reported, run continues (dry run)' ($LASTEXITCODE -eq 0 -and $o -match "unknown key.*bogus_key")
foreach ($v in 'containers_data','containers_images') { $cf = Conf 'ct' @("$v=Y", 'dry_run=Y'); $o = Run $c0f $cf; T "W01 answer $v=Y accepted" ($LASTEXITCODE -eq 0 -and $o -notmatch 'unknown key') $LASTEXITCODE }
$cf = Conf 'im' @('dry_run=Y'); foreach ($v in @('', 'nothing'), @('Q:', 'no Windows system on drive Q:'), @('C:', 'is the system drive of this computer'), @('C:\Windows', 'needs the drive letter')) { $o = (& $c0f --unattended $cf --image $v[0] 2>&1 | Out-String); T "W01 --image '$($v[0])' refused with the reason" ($LASTEXITCODE -eq 2 -and ($v[0] -eq '' -or $o -match [regex]::Escape($v[1]))) "$LASTEXITCODE $($o.Substring(0,[Math]::Min(200,$o.Length)))" }
$cf = Conf 'bm' @('memdump=maybe', 'dry_run=Y'); $o = Run $c0f $cf; T 'W01 memdump=maybe: warned, default kept, no crash' ($LASTEXITCODE -eq 0 -and $o -match 'memdump') ($o | Select-String 'memdump' | Select -First 2 | Out-String)

# W02 verify
Remove-Item "$Kit\kit_verify_report.log" -EA SilentlyContinue
$o = (& $c0f --verify 2>&1 | Out-String); T 'W02 --verify exits 0' ($LASTEXITCODE -eq 0) $LASTEXITCODE
T 'W02 verify report written next to the kit' (Test-Path "$Kit\kit_verify_report.log")
T 'W02 verify says VERIFIED (or: hashes match, signature not checkable on Server 2012 R2 without KB2999226)' ($o -match 'VERIFIED' -or $o -match 'file hashes match')
Remove-Item "$Kit\kit_verify_report.log" -EA SilentlyContinue

# W03 dry run
$cf = Conf 'dr' @('dry_run=Y'); $o = Run $c0f $cf; T 'W03 dry run exits 0, shows kit check and space numbers' ($LASTEXITCODE -eq 0 -and $o -match 'KIT INTEGRITY' -and $o -match 'Space needed|Free space')
T 'W03 dry run leaves no archive' (-not (Get-ChildItem "$Work\o-dr" -Filter *.7z -EA SilentlyContinue))

# SMB fixture: a share with own permissions, a session and an open file (over \\127.0.0.1, a real SMB connection), auditing on
foreach ($u in 'c0facc','c0fdis','c0fdel') { net user $u /delete *> $null }
net user c0facc 'Lab-Fake#2026a' /add *> $null; net user c0fdis 'Lab-Fake#2026b' /add *> $null; net user c0fdel 'Lab-Fake#2026c' /add *> $null; Start-Sleep 2
net user c0facc 'Lab-Fake#2026d' *> $null; net user c0facc /active:no *> $null; net user c0facc /active:yes *> $null; net user c0fdis /active:no *> $null; net user c0fdel /delete *> $null; Start-Sleep 3
$sd='C:\c0f-smbtest'; New-Item -ItemType Directory $sd -Force | Out-Null; Set-Content "$sd\open.txt" 'hello'; net share c0ftest /delete /y *> $null; net share c0ftest=$sd "/grant:Everyone,READ" "/grant:Administrators,FULL" *> $null
auditpol /set '/subcategory:{0CCE9224-69AE-11D9-BED3-505054503030}' /success:enable *> $null
$smbf=$null; try { $smbf=[IO.File]::Open('\\127.0.0.1\c0ftest\open.txt','Open','ReadWrite','ReadWrite') } catch { "info: open over SMB failed: $_" }
# IPv6 fixture: a listener, an established connection and UDP sockets on ::1, :: and (when present) a link-local address
$v6l=New-Object Net.Sockets.TcpListener([Net.IPAddress]::IPv6Loopback,0); $v6l.Start(); $v6p=$v6l.LocalEndpoint.Port
$v6c=New-Object Net.Sockets.TcpClient([Net.Sockets.AddressFamily]::InterNetworkV6); $v6c.Connect([Net.IPAddress]::IPv6Loopback,$v6p); $v6s=$v6l.AcceptTcpClient(); $v6cp=$v6c.Client.LocalEndPoint.Port
$v6u=New-Object Net.Sockets.UdpClient((New-Object Net.IPEndPoint([Net.IPAddress]::IPv6Loopback,0))); $v6up=$v6u.Client.LocalEndPoint.Port
$v6ll=[Net.Dns]::GetHostAddresses($env:COMPUTERNAME) | ? { $_.IsIPv6LinkLocal } | select -First 1; $v6lu=$null; if ($v6ll) { $v6lu=New-Object Net.Sockets.UdpClient((New-Object Net.IPEndPoint($v6ll,0))) }
"info: IPv6 link-local present: $([bool]$v6ll)"
# W04 full unattended run
$cf = Conf 'full'; $sw = [Diagnostics.Stopwatch]::StartNew(); $o = Run $c0f $cf; $rc = $LASTEXITCODE; $sw.Stop(); "info: full run took $([int]$sw.Elapsed.TotalSeconds) s"
$out = "$Work\o-full"; $arc = Get-ChildItem $out -Filter *.7z -EA SilentlyContinue | Select -First 1
T 'W04 full run exit 0 or 1' ($rc -eq 0 -or $rc -eq 1) $rc
T 'W04 archive created' ($null -ne $arc)
T 'W04 kit check ran first and says VERIFIED (or: hashes match, signature not checkable on Server 2012 R2)' ($o -match 'KIT INTEGRITY: VERIFIED' -or $o -match 'KIT INTEGRITY: file hashes match')
T 'W04 console summary: COLLECTION FINISHED, SHA-256, password line' ($o -match 'COLLECTION FINISHED' -and $o -match 'SHA-256' -and $o -match 'Archive password')
"info: status line: " + (($o -split "`n" | ? { $_ -match 'status' } | Select -First 2) -join ' | ')
if ($arc) {
  $n = $arc.Name; $base = $arc.BaseName
  T 'W04 archive name <HOST>_<IP>_<DD-Mon-YYYY>_<HH-MM-SS>-<5 digits>_UTC<+hhmm>.7z' ($n -match '^[A-Za-z0-9.+_-]+_(\d+\.\d+\.\d+\.\d+|noip)_\d{2}-[A-Z][a-z]{2}-\d{4}_\d{2}-\d{2}-\d{2}-\d{5}_UTC[+-]\d{4}\.7z$') $n
  & $z7 t "-p$hostShort" $arc.FullName *> $null; T 'W04 password = real short host name' ($LASTEXITCODE -eq 0)
  & $z7 t '-pWRONG-password' $arc.FullName *> $null; T 'W04 wrong password refused' ($LASTEXITCODE -ne 0)
  & $z7 l '-pWRONG-password' $arc.FullName *> $null; T 'W04 file names are encrypted' ($LASTEXITCODE -ne 0)
  $sf = Join-Path $out "$base.sha256"; T 'W04 .sha256 file matches the archive' ((Test-Path $sf) -and ((Get-Content $sf -First 1) -match ('^' + (Sha $arc.FullName) + '  ')))
  T 'W04 report.txt and custody.txt next to the archive' ((Test-Path "$out\$base.report.txt") -and (Test-Path "$out\$base.custody.txt"))
  $cu = Get-Content "$out\$base.custody.txt" -Raw; T 'W04 custody names the password source and the archive hash' ($cu -match 'hostname' -and $cu -match (Sha $arc.FullName))
  T 'W04 work folder removed after the archive test' (-not (Test-Path "$out\$base"))
  $x = "$Work\x1"; & $z7 x -y "-p$hostShort" "-o$x" $arc.FullName *> $null; $r = (Get-ChildItem $x -Directory | Select -First 1).FullName
  T 'N01 one folder inside the archive, short name C0F_<run ID>' (@(Get-ChildItem $x).Count -eq 1 -and (Split-Path $r -Leaf) -match '^C0F_[0-9A-Z]{8}$') (Split-Path $r -Leaf)
  $sl = @(Get-ChildItem $out -Filter 'C0F_*.support.log'); T 'N02 one support log beside the archive' ($sl.Count -eq 1)
  $st = Get-Content $sl[0].FullName -Raw; $ip = @(Get-WmiObject Win32_NetworkAdapterConfiguration | ? { $_.IPAddress } | % { $_.IPAddress }) -notmatch '^127\.|^::1$'
  $leak = @(); foreach ($w in @($env:COMPUTERNAME) + $ip + @('autotest')) { if ($w -and $st -match ('(?i)(?<![A-Za-z0-9])' + [regex]::Escape($w) + '(?![A-Za-z0-9])')) { $leak += $w } }
  foreach ($u in Get-ChildItem C:\Users -Directory) { if ($u.Name -notmatch '^(Public|Default.*|All Users|Administrator|admin|user|test)$' -and $st -match ('(?i)Users\\' + [regex]::Escape($u.Name) + '(?![A-Za-z0-9])')) { $leak += $u.Name } }
  T 'N02 support log: no host name, address, user folder or collector' ($leak.Count -eq 0) ($leak -join ', ')
  T 'N03 TIME USED on the screen, in the report and in the support log' ($o -match 'TIME USED' -and (Get-Content "$out\$base.report.txt" -Raw) -match 'TIME USED' -and $st -match 'TIME USED')
  T 'N04 every stage says how long it took' (@([regex]::Matches($o, '(Live state|Raw files|Analysis|Report|Hashing|Archive \+ test) finished in \d+m\d\ds')).Count -ge 6)
  $ac = @(Import-Csv "$r\parsed\accounts.csv"); $lu = @(Get-WmiObject Win32_UserAccount -Filter 'LocalAccount=True'); T 'N05 accounts.csv has every local account' (@($lu | ? { $ac.name -notcontains $_.Name }).Count -eq 0) "$($ac.Count) rows, $($lu.Count) accounts"
  T 'N05 disabled accounts are shown as disabled' (@($lu | ? { $n1=$_; $n1.Disabled -and -not ($ac | ? { $_.name -eq $n1.Name -and $_.status -match 'disabled' }) }).Count -eq 0)
  $ac | Select -First 12 | % { "info: account $($_.name) | $($_.status) | pw $($_.password_last_set_utc) | reset $($_.last_password_reset_utc) by $($_.reset_by) | created $($_.created_utc) ($($_.created_source)) by $($_.created_by)" }
  $q = $ac | ? { $_.name -eq 'c0facc' } | Select -First 1; T 'N05 new account: created today, password reset with name, enabled' ($q -and $q.status -match '^enabled' -and $q.created_utc -match '^20\d\d-' -and $q.last_password_reset_utc -match '^20\d\d-' -and $q.reset_by) ($q | ConvertTo-Json -Compress)
  $q = $ac | ? { $_.name -eq 'c0fdis' } | Select -First 1; T 'N05 disabled account: when and by whom' ($q -and $q.status -match 'disabled' -and $q.last_disabled_utc -match '^20\d\d-' -and $q.disabled_by) ($q | ConvertTo-Json -Compress)
  $q = $ac | ? { $_.name -eq 'c0fdel' } | Select -Last 1; T 'N05 deleted account found in the logs' ($q -and $q.status -match 'deleted') ($q | ConvertTo-Json -Compress)
  foreach ($u in 'c0facc','c0fdis') { net user $u /delete *> $null }
  Import-Csv "$r\live\security-products.csv" -EA SilentlyContinue | % { 'info: security product ' + (($_.PSObject.Properties | % { $_.Value }) -join ' | ') }
  $lf = @(Get-ChildItem -LiteralPath $r -Recurse -File -EA SilentlyContinue | % { $_.FullName.Length - $r.Length - 1 } | Sort -Desc | Select -First 1); T 'N06 no stored path longer than 120 characters' ($lf[0] -le 120) $lf[0]
  $os = (Get-WmiObject Win32_OperatingSystem).Caption -replace '^Microsoft ',''; T 'N07 Windows name' ($o -match [regex]::Escape(($os -split ' (Enterprise|Pro|Standard|Datacenter|Home)')[0])) "$os / $(($o -split "`n" | ? { $_ -match 'Host ' } | select -First 1))"
  T 'N08 progress lines in the support log name the current file' ($st -match 'PROGRESS ' -or $o -match 'total 0m[0-5]\ds')
  T 'W04 archive extracts' (Test-Path $r)
  foreach ($f in 'items.csv','failures.csv','errors.csv','hashes.csv','tools-used.csv','report.txt','custody.txt','c0f-run.log') { T "W04 inside: $f" (Test-Path "$r\$f") }
  $items = Import-Csv "$r\items.csv"; T 'W04 items.csv at least 15 items' ($items.Count -ge 15) $items.Count
  T 'W04 no FAILED / TIMEOUT item' (-not ($items | ? { $_.status -in 'FAILED','TIMEOUT' })) (($items | ? { $_.status -in 'FAILED','TIMEOUT' } | % { $_.id + ':' + $_.detail }) -join '; ')
  $t6=@(Import-Csv "$r\live\tcp.csv"); $u6=@(Import-Csv "$r\live\udp.csv"); "info: LIVE-NET: " + ($items | ? { $_.id -eq 'LIVE-NET' }).detail
  T 'W23 IPv6 listener listed with PID' ([bool]($t6 | ? { $_.local_address -eq '::1' -and $_.local_port -eq $v6p -and $_.state -eq 'listen' -and $_.pid -eq $PID }))
  T 'W23 IPv6 connection listed in both directions' ([bool]($t6 | ? { $_.local_address -eq '::1' -and $_.local_port -eq $v6cp -and $_.remote_address -eq '::1' -and $_.remote_port -eq $v6p -and $_.state -eq 'established' -and $_.pid -eq $PID }) -and [bool]($t6 | ? { $_.local_port -eq $v6p -and $_.remote_port -eq $v6cp -and $_.state -eq 'established' }))
  T 'W23 IPv6 UDP socket listed with PID' ([bool]($u6 | ? { $_.local_address -eq '::1' -and $_.local_port -eq $v6up -and $_.pid -eq $PID }))
  if ($v6lu) { $lp=$v6lu.Client.LocalEndPoint; T 'W23 link-local address with interface number' ([bool]($u6 | ? { $_.local_address -eq $lp.Address.ToString() -and $_.local_port -eq $lp.Port })) (($u6 | ? { $_.local_port -eq $lp.Port } | % { $_.local_address -replace '[0-9a-f]{4}','x' })) }
  $w6=@($t6 | % { $_.local_address; $_.remote_address }) + @($u6 | % { $_.local_address }) | ? { $_ -match ':' } | sort -Unique; T "W23 all $(@($w6).Count) IPv6 addresses are written as Windows writes them" (-not ($w6 | ? { [Net.IPAddress]::Parse($_).ToString() -ne $_ }))
  $o6=@(netstat -ano -p TCPv6 | ? { $_ -match 'LISTENING' } | % { ($_.Trim() -split '\s+')[1] -replace '.*:','' } | sort -Unique); $m6=@($o6 | ? { $q=$_; -not ($t6 | ? { $_.local_address -match ':' -and $_.local_port -eq $q -and $_.state -eq 'listen' }) }); T "W23 all $($o6.Count) IPv6 listening ports of netstat are listed" ($o6.Count -gt 0 -and $m6.Count -eq 0) ($m6 -join ' ')
  T 'W23 IPv4 rows still there' ([bool]($t6 | ? { $_.local_address -eq '0.0.0.0' -and $_.local_port -eq '445' -or $_.local_address -match '^\d+\.' }) -and [bool]($u6 | ? { $_.local_address -match '^\d+\.' }))
  $v6c.Close(); $v6s.Close(); $v6l.Stop(); $v6u.Close(); if ($v6lu) { $v6lu.Close() }
  if ($smbf) { $smbf.Close() }
  $sm=[IO.File]::ReadAllText("$r\live\smb-summary.txt"); "info: SMB summary:"; $sm -split "`r`n" | % { "info:   $_" }
  T 'W20 SMB item OK' (($items | ? { $_.id -eq 'LIVE-SMB' }).status -eq 'OK') (($items | ? { $_.id -eq 'LIVE-SMB' } | % { $_.status + ' ' + $_.detail }))
  T 'W20 server service running, port 445 yes' ($sm -match 'LanmanServer\) : running' -and $sm -match 'port 445 listening\s+: yes')
  $real1 = $null; try { $real1 = (Get-SmbServerConfiguration).EnableSMB1Protocol } catch {}; $says1 = $sm -match 'SMB1     : ON'; $drv = Test-Path "$env:windir\System32\drivers\srv.sys"
  "info: Windows says EnableSMB1Protocol=$real1, srv.sys present=$drv, C0F says SMB1 on=$says1"; T 'W20 SMB1 state agrees with Windows' ($says1 -eq ([bool]$real1 -and $drv))
  $ss = Import-Csv "$r\live\smb-sessions.csv"; T 'W20 the open session is listed' (@($ss).Count -ge 1) (@($ss).Count); @($ss) | % { "info: session client=$($_.client -replace '\d+\.\d+\.\d+\.\d+','<ip>') user=$($_.user) open=$($_.open_files)" }
  $of = Import-Csv "$r\live\smb-open-files.csv"; T 'W20 the open file is listed with read+write' ([bool](@($of) | ? { $_.path -like '*open.txt' -and $_.access -like 'read+write*' })) (@($of) | % { $_.path + ' ' + $_.access } | Out-String)
  $ac = Import-Csv "$r\live\share-acl.csv"; T 'W20 share permission Everyone=read' ([bool](@($ac) | ? { $_.share -eq 'c0ftest' -and $_.permission_of -eq 'share' -and $_.sid -eq 'S-1-1-0' -and $_.rights -eq 'read' }))
  T 'W20 share permission Administrators=full' ([bool](@($ac) | ? { $_.share -eq 'c0ftest' -and $_.permission_of -eq 'share' -and $_.sid -eq 'S-1-5-32-544' -and $_.rights -eq 'full' })); T 'W20 folder permissions listed' ([bool](@($ac) | ? { $_.share -eq 'c0ftest' -and $_.permission_of -eq 'folder' }))
  if ((Get-Command Get-SmbSession -EA SilentlyContinue)) { $v = Get-Content "$r\live\smb-versions.txt" -Raw; T 'W20 SMB version per session' ($v -match '"?\d\.\d+(\.\d+)?"?') ($v.Substring(0,[Math]::Min(300,$v.Length))); (($v -split "`r?`n") | ? { $_ -match '^"' } | Select -First 3) | % { "info:   " + ($_ -replace '\d+\.\d+\.\d+\.\d+','<ip>') } }
  $ap = Import-Csv "$r\live\audit-policy.csv"; T 'W20 audit policy read, File Share = success' ([bool](@($ap) | ? { $_.guid -like '0cce9224*' -and $_.setting -like 'success*' })) (@($ap).Count)
  $hi = Import-Csv "$r\parsed\events-highlights.csv"; "info: highlight SMB events: " + ((@($hi) | ? { $_.event_id -in '5140','5142','5143','5144','5145','3000','551' } | group event_id | % { $_.Name + 'x' + $_.Count }) -join ' ')
  $lx=@($hi | ? { $_.log -like '*(live export)' }); $rx=@{}; $hi | ? { $_.log -notlike '*(live export)' } | % { $rx["$($_.channel)|$($_.record_id)"]=1 }; "info: newer events from the live export in the highlights: $($lx.Count) of $(@($hi).Count) rows"
  T 'N06 live export events in the highlights are not duplicates' (@($lx | ? { $rx["$($_.channel)|$($_.record_id)"] }).Count -eq 0)
  $lc=@(Import-Csv "$r\live\events-last-hour\Security.csv"); $hk=@{}; $hi | ? { $_.channel -eq 'Security' } | % { $hk[$_.record_id]=1 }; $am=@($lc | ? { $_.event_id -in '4720','4722','4724','4725','4726','4738' })
  T 'N06 every account event of the live export is in the highlights' ($am.Count -gt 0 -and @($am | ? { -not $hk[$_.record_id] }).Count -eq 0) "$($am.Count) account events"
  T 'N06 live export has no event without a time' (@($lc | ? { $_.time_utc -notlike '20*' }).Count -eq 0) "$($lc.Count) events"
  $lh = Import-Csv "$r\live\events-last-hour\Security.csv"; T 'W22 the newest share events (5140) are in the live export' ([bool](@($lh) | ? { $_.event_id -eq '5140' })) (@($lh).Count)
  $lg = Get-Content "$r\c0f-run.log"; T 'W21 every log line has a UTC time' (-not ($lg | ? { $_ -and $_ -notmatch '^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z ' })) (($lg | ? { $_ -and $_ -notmatch '^\d{4}-' } | select -First 2) -join '|')
  T 'W21 log has run info, durations and sizes' (($lg -match 'RUNINFO c0f=').Count -ge 1 -and ($lg -match 'RESULT .*duration=.*size=').Count -ge 15); ($lg -match 'RUNINFO') | % { "info: " + ($_ -replace '\d+\.\d+\.\d+\.\d+','<ip>') }; ($lg -match 'Raw copy:') | % { "info: $_"; T 'W21 every listed file handled' ($_ -match 'Raw copy: (\d+) of \1 files') }
  $er = @(Import-Csv "$r\errors.csv"); "info: errors.csv rows: $($er.Count)"; T 'W21 every error has a cause and a fix' (-not ($er | ? { -not $_.likely_cause -or -not $_.how_to_fix })); $er | select -First 6 | % { "info: err $($_.item) | $($_.error) | $($_.likely_cause)" }
  foreach ($id in 'LIVE-TIME','LIVE-CTR','LIVE-DB','RAW-TIME','RAW-DBFOR','RAW-DOCKERFILES','RAW-CTRVOL','RAW-EVTX') { $it = $items | ? { $_.id -eq $id }; T "W04 item $id is listed (even when empty/skipped)" ([bool]$it) ''; if ($it) { "info: $id = $($it.status) $($it.detail)" } }
  T 'W04 LIVE-TIME has time evidence files' ((Get-ChildItem "$r\live\time" -File -EA SilentlyContinue | Measure).Count -ge 5) ((Get-ChildItem "$r\live\time" -File -EA SilentlyContinue | Measure).Count)
  "info: live\time files: " + ((Get-ChildItem "$r\live\time" -File -EA SilentlyContinue | % { $_.Name }) -join ', ')
  $rf = "$r\raw\files"
  $ev = (Get-ChildItem $rf -Recurse -File -Filter *.evtx -EA SilentlyContinue | Measure).Count; $evTop = (Get-ChildItem "$rf\C\Windows\System32\winevt\Logs" -File -Filter *.evtx -EA SilentlyContinue | Measure).Count
  T 'W04 event logs copied (>= 5)' ($ev -ge 5) $ev
  "info: evtx copied total=$ev top-level=$evTop"
  $csv = (Get-ChildItem "$r\parsed\evtx" -Filter *.csv -EA SilentlyContinue | Measure).Count; T 'W04 evtx parsed to CSV (>= 20 files incl. subfolder logs)' ($csv -ge 20) $csv
  $sysc = Get-ChildItem "$r\parsed\evtx" -Filter 'System.evtx.csv' -EA SilentlyContinue; T 'W04 System log CSV has events' ($sysc -and ((Import-Csv $sysc.FullName | Measure).Count -ge 100))
  $pe = $items | ? { $_.id -eq 'PARSE-EVTX' }; T 'W04 PARSE-EVTX item OK' ($pe -and $pe.status -eq 'OK') ($pe.status + ' ' + $pe.detail)
  T 'W04 live data present' ((Test-Path "$r\live\processes.csv") -and (Test-Path "$r\live\services.csv") -and (Test-Path "$r\live\tcp.csv"))
  $hv = Get-ChildItem $rf -Recurse -File -Filter SYSTEM -EA SilentlyContinue | Select -First 1; T 'W04 raw SYSTEM hive copied (regf)' ($hv -and ([Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($hv.FullName)[0..3]) -eq 'regf'))
  foreach ($f in 'logon-sessions.csv','hardware.csv','volume-health.csv','adapters.csv','arp.csv','routes.csv','shares.csv','sessions.csv','group-members.csv') { T "W24 live: $f present and not empty" ((Import-Csv "$r\live\$f" -EA SilentlyContinue | Measure).Count -ge 1) }
  T 'W24 tcp.csv names the program of a connection, with its path' ([bool](Import-Csv "$r\live\tcp.csv" | ? { $_.process -eq 'svchost.exe' }) -and [bool]((Import-Csv "$r\live\tcp.csv")[0].PSObject.Properties.Name -match 'path'))
  T 'W24 group-members.csv has SIDs' ([bool](Import-Csv "$r\live\group-members.csv" | ? { $_.member_sid -match '^S-1-5-21-.*-500$' }))
  $sy = Import-Csv "$r\live\system.csv"; T 'W24 system.csv has the time zone and the last boot' (($sy | ? { $_.key -in 'time_zone','last_boot_utc' } | Measure).Count -eq 2)
  $bt = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime(); $bs = [datetime]::Parse((($sy | ? { $_.key -eq 'last_boot_utc' }).value -replace 'Z$','')); T 'W24 the last boot is the one Windows says (2 minutes)' ([Math]::Abs(($bt - $bs).TotalSeconds) -lt 120) "$bt / $bs"
  T 'W24 user-files.csv has SHA-1 and owner columns' ((Get-Content "$r\parsed\user-files.csv" -First 1) -match ',sha1,owner$')
  T 'W04 MFT copy and bodyfile' ((Get-ChildItem "$r\raw\mft" -File -EA SilentlyContinue | Measure).Count -ge 3)
  $rep = Get-ChildItem $r -File -Filter 'C0F Windows *.html' | Select -First 1; T 'W04 HTML report present' ([bool]$rep) ''
  if ($rep) { $rt = Get-Content $rep.FullName -Raw; T 'W04 HTML report: no-data section and this host' ($rt -match 'no data found' -and $rt -match [regex]::Escape('"host":"' + $hostShort + '"')) }
  $bad = 0; $n2 = 0; foreach ($row in (Import-Csv "$r\hashes.csv")) { $p = Join-Path $r $row.file; $n2++; if (($p.Length -lt 255 -and -not (Test-Path -LiteralPath $p)) -or (Sha $p) -ne $row.sha256) { $bad++; "info: hash mismatch: $($row.file)" } }
  T "W04 hashes.csv: all $n2 rows match the extracted files" ($bad -eq 0 -and $n2 -gt 20) "bad=$bad"
  T 'W04 no kit_verify_report.log left in the kit' (-not (Test-Path "$Kit\kit_verify_report.log"))
  Remove-Item $x -Recurse -Force -EA SilentlyContinue
}
Remove-Item "$Work\o-full" -Recurse -Force -EA SilentlyContinue

# W05 tampered kit: warn, continue, COMPROMISED
$k2 = "$Work\kit2"; Copy-Item $Kit $k2 -Recurse; [IO.File]::AppendAllText("$k2\docs\VERIFY.md", 'x')
$cf = Conf 'tm'; $o = Run "$k2\c0f.exe" $cf
T 'W05 tampered kit: run continues (exit 0/1)' ($LASTEXITCODE -le 1) $LASTEXITCODE
T 'W05 tampered kit: warning and COMPROMISED shown' ($o -match 'COMPROMISED')
T 'W05 tampered kit: archive made' ([bool](Get-ChildItem "$Work\o-tm" -Filter *.7z -EA SilentlyContinue))
Remove-Item $k2 -Recurse -Force -EA SilentlyContinue; Remove-Item "$Work\o-tm" -Recurse -Force -EA SilentlyContinue

# W06 relative output folder, size limit, archive=N
Push-Location $Work; $cf = Conf 'rel' @('archive=N', 'max_file_mb=1'); (Get-Content $cf) -replace 'output_folder=.*', 'output_folder=rel-out' | Set-Content $cf -Encoding ASCII
$o = Run $c0f $cf; Pop-Location
$wd = Get-ChildItem "$Work\rel-out" -Directory -EA SilentlyContinue | Sort LastWriteTime -Desc | Select -First 1
T 'W06 relative output folder works, archive=N keeps the work folder' ($null -ne $wd)
if ($wd) { $fl = Import-Csv "$($wd.FullName)\failures.csv" -EA SilentlyContinue
  T 'W06 max_file_mb=1: large files listed as SKIPPED_TOO_LARGE' ([bool]($fl | ? { $_.status -eq 'SKIPPED_TOO_LARGE' }))
  T 'W06 max_file_mb=1: the real SOFTWARE hive was not copied' (-not (Test-Path "$($wd.FullName)\raw\files\C\Windows\System32\config\SOFTWARE")) }
$cf = Conf 'mf' @('max_file_mb=0', 'dry_run=Y'); $o = Run $c0f $cf; T 'W06 max_file_mb=0: warned, run continues' ($LASTEXITCODE -le 2) $LASTEXITCODE

# W07 FAT32 target (only with -Fat): archive split into .7z.001
if ($Fat) {
  $vhd = "$Work\fat.vhd"; $ds = "create vdisk file=`"$vhd`" maximum=9000 type=expandable`nselect vdisk file=`"$vhd`"`nattach vdisk`ncreate partition primary`nformat fs=fat32 quick label=C0FFAT`nassign letter=Z"
  $ds | Set-Content "$Work\ds.txt" -Encoding ASCII; diskpart /s "$Work\ds.txt" *> $null
  if (Test-Path Z:\) { $cf = Conf 'fat'; (Get-Content $cf) -replace 'output_folder=.*', 'output_folder=Z:\o' | Set-Content $cf -Encoding ASCII; $o = Run $c0f $cf; $parts = Get-ChildItem 'Z:\o' -Filter '*.7z.001' -EA SilentlyContinue
    T 'W07 FAT32 target: archive written as NAME.7z.001' ($null -ne $parts) ($o | Select-String 'ARCHIVE FAILED|not enough' | Out-String)
    if ($parts) { & $z7 t "-p$hostShort" $parts[0].FullName *> $null; T 'W07 FAT32 archive tests OK' ($LASTEXITCODE -eq 0) }
    "select vdisk file=`"$vhd`"`ndetach vdisk" | Set-Content "$Work\ds2.txt" -Encoding ASCII; diskpart /s "$Work\ds2.txt" *> $null
  } else { T 'W07 FAT32 test volume could be created' $false 'diskpart did not mount Z:' } }

# W08 RAM image (only with -Ram)
if ($Ram) {
  $cf = Conf 'ram' @('memdump=Y', 'archive=N'); $o = Run $c0f $cf; $wd = Get-ChildItem "$Work\o-ram" -Directory -EA SilentlyContinue | Select -First 1
  if (-not $wd) { 'RAM run: no work folder; exit ' + $LASTEXITCODE; ($o -split "`n" | Select -Last 12) | % { '   | ' + $_.TrimEnd() } }
  else { $mi = Import-Csv "$($wd.FullName)\items.csv" | ? { $_.id -eq 'MEM-RAM' }; $img = Get-Item "$($wd.FullName)\raw\memory\physmem.raw" -EA SilentlyContinue; $inst = (Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory
    T 'W08 RAM: MEM-RAM item OK' ($mi -and $mi.status -eq 'OK') ($mi.status + ' ' + $mi.detail)
    T 'W08 RAM: physmem.raw at least 90% of installed memory' ($img -and $img.Length -ge ($inst * 0.9)) ("$($img.Length) vs $inst")
    T 'W08 RAM: kernel driver removed again' (-not (Get-Service -Name pmem -EA SilentlyContinue)) }
  Remove-Item "$Work\o-ram" -Recurse -Force -EA SilentlyContinue
}
"RESULT: $script:fails failure(s)"; exit $script:fails
