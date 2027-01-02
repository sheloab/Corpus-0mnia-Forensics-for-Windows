# win-casefields.ps1 : tests for incident ID / incident name / collector name (defaults, given values, refusals, questions, hostile text)
#   powershell -ExecutionPolicy Bypass -File win-casefields.ps1 -Kit C:\kit\C0F-KIT
param([string]$Kit = 'C:\kit\C0F-KIT', [string]$Work = 'C:\c0f-cf')
if (-not (Test-Path (Join-Path $Kit 'c0f.exe'))) { "FAIL no kit: $Kit\c0f.exe not found"; 'RESULT: 1 failure(s)'; exit 1 }
$ErrorActionPreference = 'Continue'; $ProgressPreference = 'SilentlyContinue'; $script:fails = 0; $exe = Join-Path $Kit 'c0f.exe'
function T($name, $ok, $info = '') { if ($ok) { "PASS $name" } else { "FAIL $name  $info"; $script:fails++ } }
Remove-Item $Work -Recurse -Force -EA SilentlyContinue; New-Item -ItemType Directory $Work | Out-Null; $script:n = 0
function Run([string[]]$kv) {   # answers file -> exit code, screen text, result folder
  $script:n++; $d = "$Work\o$($script:n)"; $cf = "$Work\a$($script:n).conf"; [IO.File]::WriteAllLines($cf, [string[]](@('memdump=N', 'archive=N', "output_folder=$d") + $kv), (New-Object Text.UTF8Encoding($false)))
  $o = (& $exe --unattended $cf 2>&1 | Out-String); [pscustomobject]@{ Rc = $LASTEXITCODE; Out = $o; Dir = $d } }
function Rep($d, $f = 'report.txt') { $x = Get-ChildItem $d -Recurse -Filter $f -EA SilentlyContinue | Select -First 1; if ($x) { [IO.File]::ReadAllText($x.FullName) } else { '' } }
# values that are not allowed: a warning, and the default is used (nothing stops a collection)
foreach ($b in 'bad id!', 'a/b', ('x' * 65)) { $r = Run @("incident_id=$b", 'dry_run=Y'); T "CF1 incident_id '$($b.Substring(0,[Math]::Min(10,$b.Length)))' not taken, run continues" ($r.Rc -eq 0 -and $r.Out -notmatch ('ID: ' + [regex]::Escape($b) + ' ')) "$($r.Rc)" }
$r = Run @('dry_run=Y'); T 'CF2 nothing given: date-time ID, default name, anonymous' ($r.Rc -eq 0 -and $r.Out -match '\d{8}-\d{6}' -and $r.Out -match 'C0F for Windows on \d{4}-\d{2}-\d{2}' -and $r.Out -match 'anonymous') ($r.Out | Select-String 'anonymous|Incident' | Out-String)
$r = Run @('incident_id=2026Dec17', 'incident_name=Case on XYZ123. Ltd', 'collector=Anynymous007'); $t = Rep $r.Dir
T 'CF3 given values: run ends with 0 or 1' ($r.Rc -le 1) $r.Rc
T 'CF3 given values are in the report' ($t -match ': 2026Dec17' -and $t -match ': Case on XYZ123\. Ltd' -and $t -match ': Anynymous007') (($t -split "`n" | Select -First 20) -join '|')
$h = Rep $r.Dir 'C0F Windows *.html'; T 'CF3 given values are in the HTML report' ($h -match '"2026Dec17"' -and $h -match '"Case on XYZ123\. Ltd"')
Remove-Item $r.Dir -Recurse -Force -EA SilentlyContinue
$bad = 'q"uote $HOME `id` & ; | < > %PATH% ^ </script><b>x'; $r = Run @('incident_id=SC16', "incident_name=$bad", "collector=A B'c"); $t = Rep $r.Dir
T 'CF4 hostile text: run ends with 0 or 1' ($r.Rc -le 1) $r.Rc
T 'CF4 hostile text kept literally, nothing expanded' ($t.Contains('q"uote $HOME `id` & ; | < > %PATH% ^') -and $t -match ": A B'c") (($t -split "`n" | ? { $_ -match 'uote|A B' }) -join '|')
$h = Rep $r.Dir 'C0F Windows *.html'; T 'CF4 hostile text cannot end the script block of the HTML report' ($h -and $h -cnotmatch '</script><b>x' -and $h.Contains('\u003c/script>\u003cb>x')) "length $($h.Length)"
"RESULT: $script:fails failure(s)"; exit $script:fails
