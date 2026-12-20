# FreeGuard health check. Read-only: changes nothing, installs nothing, scans nothing.
# Runs the app's own code (loaded from the exe) against this PC. Run from an Administrator PowerShell for full coverage:
#   powershell -ExecutionPolicy Bypass -File .\verify.ps1 [-Exe "C:\Program Files\FreeGuard\FreeGuard.exe"]
param([string]$Exe = "$PSScriptRoot\dist\FreeGuard\FreeGuard.exe")
$ErrorActionPreference = 'Continue'
$script:fails = 0
function Report($ok, $name, $detail) {
    $tag = @{ $true = 'PASS'; $false = 'FAIL'; 'warn' = 'WARN'; 'info' = 'INFO' }[$ok]
    if ($ok -eq $false) { $script:fails++ }
    $color = @{ PASS = 'Green'; FAIL = 'Red'; WARN = 'Yellow'; INFO = 'Gray' }[$tag]
    Write-Host ("[{0}] {1}{2}" -f $tag, $name, $(if ($null -ne $detail -and "$detail" -ne '') { ": $detail" })) -ForegroundColor $color
}

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole('Administrators')
Report 'info' 'Running as administrator' $admin

$asm = [Reflection.Assembly]::LoadFrom((Resolve-Path $Exe))
$ui = $asm.GetType('Ui'); $psType = $asm.GetType('Ps')
function Const($name) { $ui.GetField($name, [Reflection.BindingFlags]'NonPublic,Static,Public').GetRawConstantValue() }
function AppRun($script, [object[]]$a = @()) { $psType.GetMethod('Run').Invoke($null, @($script, $null, $null, $null, $a)) }
$asr = Const 'AsrIds'

# 1. Every embedded PowerShell script parses.
$bad = @()
foreach ($f in $ui.GetFields([Reflection.BindingFlags]'NonPublic,Static,Public') | Where-Object { $_.IsLiteral -and $_.Name -like '*Ps' }) {
    $code = $f.GetRawConstantValue().Replace('{ASR}', $asr).Replace('{TYPE}', 'QuickScan')
    $errs = $null; [void][Management.Automation.Language.Parser]::ParseInput($code, [ref]$null, [ref]$errs)
    if ($errs) { $bad += $f.Name }
}
Report ($bad.Count -eq 0) 'All app scripts parse' ($bad -join ', ')

# 2. Hashing used by BreachGuard.
Report ([bool]$asm.GetType('Core').GetMethod('SelfTest').Invoke($null, $null)) 'Password hashing self-test'

# 3. Defender status through the app's own status script.
$st = (AppRun (Const 'StatusPs').Replace('{ASR}', $asr)) | Where-Object { $_.Trim() } | Select-Object -Last 1
$p = "$st".Trim() -split '\|'
Report ($p.Count -ge 6) 'Defender status readable' $st
if ($p.Count -ge 6) {
    Report ($p[0] -eq 'True') 'Real-time protection on'
    Report $(if ($p[5] -eq 'True') { $true } else { 'warn' }) 'Tamper Protection on' $(if ($p[5] -ne 'True') { 'turn it on in Windows Security so malware cannot disable Defender' })
    Report $(if ([int]$p[1] -le 1) { $true } else { 'warn' }) 'Virus definitions fresh' "$($p[1]) day(s) old"
}

# 4. Real-time threat alerts need the Defender detection log.
try { [void](Get-WinEvent -LogName 'Microsoft-Windows-Windows Defender/Operational' -MaxEvents 1 -ErrorAction Stop); Report $true 'Defender detection log readable (threat alerts)' }
catch { Report $false 'Defender detection log readable (threat alerts)' $_.Exception.Message }

# 5. Windows Update driver search, through the app's STA PowerShell (search only, nothing is installed).
$t0 = Get-Date
$drv = AppRun "`$s = New-Object -ComObject Microsoft.Update.Session; `$r = `$s.CreateUpdateSearcher().Search(""IsInstalled=0 and Type='Driver' and IsHidden=0""); '@N|' + `$r.Updates.Count; foreach (`$u in `$r.Updates) { '@T|' + `$u.Title }"
$n = ($drv | Where-Object { $_ -like '@N|*' }) -replace '@N\|', ''
Report ($n -ne $null -and $n -ne '') 'Driver updater can search Windows Update' ("{0} driver update(s) available, {1:N0}s" -f $n, ((Get-Date) - $t0).TotalSeconds)
$drv | Where-Object { $_ -like '@T|*' } | ForEach-Object { Report 'info' '  available' ($_ -replace '@T\|', '') }
if (-not $admin) { Report 'info' 'Driver download/install' 'needs administrator, not tested' }

# 6. Second-opinion pipeline on a harmless temp file (no VirusTotal key, so no network call).
$tmp = Join-Path $env:TEMP 'freeguard-verify.txt'; 'freeguard health check' | Set-Content $tmp
$v = AppRun (Const 'VerifyPs') @($tmp, '', (Join-Path $env:TEMP 'freeguard-verify-data'))
Remove-Item $tmp
Report ([bool]($v | Where-Object { $_ -like '@HASH|*' }) -and [bool]($v | Where-Object { $_ -like '@SIG|*' })) 'File check (hash + signature)' (($v | Where-Object { $_ -like '@CLAM|*' -or $_ -like '@VT|*' }) -join '  ')

# 7. ClamAV.
$clam = Join-Path $env:ProgramFiles 'ClamAV\clamscan.exe'
if (Test-Path $clam) {
    $db = Test-Path (Join-Path $env:ProgramFiles 'ClamAV\database\*.c?d')
    Report $(if ($db) { $true } else { 'warn' }) 'ClamAV installed' $(if ($db) { (& $clam --version) } else { 'no signatures yet: run a ClamAV scan once' })
} else { Report 'info' 'ClamAV' 'not installed yet (the first ClamAV scan installs it)' }

# 8. Online services.
try { $b = (Invoke-WebRequest 'https://api.pwnedpasswords.com/range/5BAA6' -UseBasicParsing).Content; Report ($b -match '1E4C9B93F3F0682250B6CF8331B7EE68FD8') 'BreachGuard service reachable' }
catch { Report $false 'BreachGuard service reachable' $_.Exception.Message }
$vt = AppRun (Const 'VtPs') @(('0' * 64), $Exe)
Report ([bool]($vt | Where-Object { $_.Trim() -eq '@BADKEY' })) 'VirusTotal reachable (test key correctly rejected)'
$key = Join-Path $env:LOCALAPPDATA 'FreeGuard\vt.key'
Report 'info' 'VirusTotal API key saved' (Test-Path $key)

# 9. Background protection and tamper resistance.
$task = Get-ScheduledTask -TaskName FreeGuard -ErrorAction SilentlyContinue
if ($task) {
    Report ($task.Principal.RunLevel -eq 'Highest') 'Startup task runs elevated (standard-user malware cannot kill it)'
    Report ([bool]($task.Triggers | Where-Object { $_.Repetition.Interval -eq 'PT5M' })) 'Watchdog relaunches every 5 minutes'
    Report ($task.Settings.ExecutionTimeLimit -eq 'PT0S') 'No run-time limit'
} else { Report 'info' 'Startup task' 'off (tray menu > Start with Windows, with the folder in C:\Program Files)' }
$running = Get-Process FreeGuard -ErrorAction SilentlyContinue
Report 'info' 'FreeGuard running' ([bool]$running)
$dl = (New-Object -ComObject Shell.Application).NameSpace('shell:Downloads').Self.Path
Report (Test-Path $dl) 'Downloads folder watched' $dl
Report (Test-Path "$env:WINDIR\Media\Alarm01.wav") 'Alert chime sound present'

Write-Host ''
if ($script:fails) { Write-Host "$($script:fails) check(s) FAILED" -ForegroundColor Red; exit 1 } else { Write-Host 'All checks passed.' -ForegroundColor Green }
