// FreeGuard: free Windows 11 security app. Engine = Microsoft Defender (kernel-level, signed, updated daily).
// Compiles with the C# 5 compiler that ships in Windows; see build.ps1.
using System;
using System.Collections.Generic;
using System.Management.Automation;
using System.Net;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Markup;
using System.Windows.Media;
using System.Windows.Shapes;
using System.Windows.Threading;
using System.Diagnostics.Eventing.Reader;
using System.Management.Automation.Runspaces;
using System.Threading;
using WinForms = System.Windows.Forms;

public static class Core
{
    public static string Sha1Hex(string s)
    {
        using (var sha = SHA1.Create())
        {
            var sb = new StringBuilder();
            foreach (var b in sha.ComputeHash(Encoding.UTF8.GetBytes(s))) sb.Append(b.ToString("X2"));
            return sb.ToString();
        }
    }

    // Pwned Passwords range response: "SUFFIX:COUNT" per line.
    public static int PwnedCount(string body, string suffix)
    {
        foreach (var line in body.Split('\n'))
        {
            var p = line.Trim().Split(':');
            int n;
            if (p.Length == 2 && p[0] == suffix && int.TryParse(p[1], out n)) return n;
        }
        return 0;
    }

    public static bool SelfTest()
    {
        var h = Sha1Hex("password");
        return h == "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8"
            && PwnedCount("AAA:1\r\n" + h.Substring(5) + ":42\r\nBBB:2", h.Substring(5)) == 42
            && PwnedCount("AAA:1", h.Substring(5)) == 0;
    }
}

static class Program
{
    [DllImport("dwmapi.dll")] static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int value, int size);

    public static T Load<T>(string name)
    {
        using (var s = Assembly.GetExecutingAssembly().GetManifestResourceStream(name)) return (T)XamlReader.Load(s);
    }

    public static void DarkTitle(Window win)
    {
        win.SourceInitialized += delegate { int on = 1; DwmSetWindowAttribute(new WindowInteropHelper(win).Handle, 20, ref on, 4); };
    }

    [STAThread]
    static int Main(string[] args)
    {
        ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
        var exe = Assembly.GetExecutingAssembly().Location;
        bool background = Array.IndexOf(args, "--background") >= 0;

        // One instance. A second launch just brings up the running one's window
        // (the startup watchdog's relaunches stay silent).
        bool first;
        var mutex = new Mutex(true, @"Local\FreeGuard.Instance", out first);
        bool created;
        var showEvt = new EventWaitHandle(false, EventResetMode.AutoReset, @"Local\FreeGuard.Show", out created);
        if (!first && OtherInstance(exe))   // mutex alone could be squatted by malware, so confirm a real FreeGuard runs
        {
            if (!background) showEvt.Set();
            return 0;
        }

        // Yield to everything you're doing; child processes (ClamAV) inherit this.
        try { System.Diagnostics.Process.GetCurrentProcess().PriorityClass = System.Diagnostics.ProcessPriorityClass.BelowNormal; } catch { }
        var app = new Application { ShutdownMode = ShutdownMode.OnExplicitShutdown };
        app.Resources = Load<ResourceDictionary>("Styles.xaml");
        var w = Load<Window>("MainWindow.xaml");
        DarkTitle(w);
        var ui = new Ui(w, exe);
        new Thread(() => { while (true) { showEvt.WaitOne(); app.Dispatcher.BeginInvoke(new Action(ui.ShowWindow)); } }) { IsBackground = true }.Start();
        if (!background) ui.ShowWindow();
        app.Run();
        GC.KeepAlive(mutex);
        return 0;
    }

    static bool OtherInstance(string exe)
    {
        var me = System.Diagnostics.Process.GetCurrentProcess();
        foreach (var p in System.Diagnostics.Process.GetProcessesByName(me.ProcessName))
        {
            if (p.Id == me.Id) continue;
            try { if (string.Equals(p.MainModule.FileName, exe, StringComparison.OrdinalIgnoreCase)) return true; }
            catch { }
        }
        return false;
    }
}

// Runs PowerShell in-process on an STA thread (Windows Update's COM API needs STA, like powershell.exe).
static class Ps
{
    public static List<string> Run(string script, Action<string> onOutput, Action<string> onProblem, Action<PowerShell> track, object[] args)
    {
        var lines = new List<string>();
        using (var rs = RunspaceFactory.CreateRunspace())
        {
            rs.ApartmentState = ApartmentState.STA;
            rs.ThreadOptions = PSThreadOptions.ReuseThread;
            rs.Open();
            using (var ps = PowerShell.Create())
            {
                ps.Runspace = rs;
                ps.AddScript("Set-ExecutionPolicy Bypass -Scope Process -Force; $ProgressPreference = 'SilentlyContinue'");
                ps.AddStatement().AddScript(script);
                foreach (var a in args) ps.AddArgument(a);
                ps.AddCommand("Out-String").AddParameter("Stream").AddParameter("Width", 4096);
                if (onProblem != null)
                {
                    ps.Streams.Warning.DataAdded += (s, e) => onProblem("! " + ps.Streams.Warning[e.Index].Message);
                    ps.Streams.Error.DataAdded += (s, e) => onProblem("x " + ps.Streams.Error[e.Index]);
                }
                var output = new PSDataCollection<PSObject>();
                output.DataAdded += (s, e) =>
                {
                    var t = output[e.Index].ToString();
                    lock (lines) lines.Add(t);
                    // Lines starting with '@' are machine-readable results for the app, not for the log.
                    if (onOutput != null && t.Trim().Length > 0 && !t.TrimStart().StartsWith("@")) onOutput(t);
                };
                if (track != null) track(ps);
                try { ps.Invoke<PSObject>(null, output); }
                finally { if (track != null) track(null); }
            }
        }
        return lines;
    }
}

class Finding
{
    public string Source, Path, AllPaths, Name, Category, Severity, Process, ThreatId, Hash, Signer, QuarantinedTo, Verdict;
    public bool Dangerous;
    public List<string> Engines = new List<string>();
}

class Ui
{
    // Attack Surface Reduction rules (Microsoft docs, verified 2026-12). Left out on purpose:
    // 01443614 "prevalence/age" (blocks your own new/unsigned apps, including FreeGuard) and a8f5898e (Exchange servers only).
    const string AsrIds = "'56a863a9-875e-4185-98a7-b882c64b5ce5','9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2','e6db77e5-3df2-4cf1-b95a-636979351e5b'," +
        "'7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c','d4f940ab-401b-4efc-aadc-ad5f3c50688a','be9ba2d9-53ea-4cdc-84e5-9b1eeee46550'," +
        "'5beb7efe-fd9a-4556-801d-275e5ffc04cc','d3e037e1-3eb8-44c8-a917-57927947596d','3b576869-a4ec-4529-8536-b80a7769e899'," +
        "'75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84','26190899-1602-49e8-8b27-eb1d0a1ce869','d1e49aac-8f56-4280-b9ba-993a6d77406c'," +
        "'33ddedf1-c6e0-47cb-833e-de6133960387','b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4','c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb'," +
        "'92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b','c1db55ab-c21a-4637-bb3f-a12568109d35'";
    const int AsrCount = 17;

    const string StatusPs = @"
$ids = @({ASR}); $s = Get-MpComputerStatus; $p = Get-MpPreference
$ri = @($p.AttackSurfaceReductionRules_Ids | Where-Object { $_ }); $ra = @($p.AttackSurfaceReductionRules_Actions); $n = 0
for ($i = 0; $i -lt $ri.Count; $i++) { if ($ids -contains $ri[$i] -and $ra[$i] -eq 1) { $n++ } }
'{0}|{1}|{2}|{3}|{4}|{5}' -f $s.RealTimeProtectionEnabled, $s.AntivirusSignatureAge, $p.EnableControlledFolderAccess, $n, $p.EnableNetworkProtection, $s.IsTamperProtected";

    // Startup + watchdog: elevated at sign-in (no UAC prompt), and every 5 minutes relaunch if something killed it.
    internal const string TaskPs = @"param($exe)
$user = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$a = New-ScheduledTaskAction -Execute $exe -Argument '--background'
$logon = New-ScheduledTaskTrigger -AtLogOn -User $user
$watch = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 5)
$p = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Highest
$s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -StartWhenAvailable
Register-ScheduledTask -TaskName 'FreeGuard' -Action $a -Trigger $logon, $watch -Principal $p -Settings $s -Force | Out-Null
Start-ScheduledTask -TaskName 'FreeGuard'";
    internal const string RemoveTaskPs = "Unregister-ScheduledTask -TaskName 'FreeGuard' -Confirm:$false -ErrorAction SilentlyContinue";

    // Second opinion on a new file: signature, ClamAV, VirusTotal (fingerprint only).
    const string VerifyPs = @"param($path, $key, $data)
$h = (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash
'@HASH|' + $h
$tf = Join-Path $data 'trusted.txt'
if ((Test-Path $tf) -and ((Get-Content $tf) -contains $h)) { '@TRUSTED'; return }
$sig = Get-AuthenticodeSignature -LiteralPath $path
if ($sig.Status -eq 'Valid') { '@SIG|Signed by ' + $sig.SignerCertificate.GetNameInfo('SimpleName', $false) } elseif ($sig.SignerCertificate) { '@SIG|Signature INVALID (' + $sig.Status + ')' } else { '@SIG|Not signed' }
# VirusTotal first: a quick lookup that costs this PC almost nothing.
$vtKnown = $false
if (-not $key) { '@VT|NA' }
else {
  try {
    $r = Invoke-RestMethod ('https://www.virustotal.com/api/v3/files/' + $h) -Headers @{ 'x-apikey' = $key }
    $s = $r.data.attributes.last_analysis_stats
    '@VT|' + $s.malicious + '|' + $s.suspicious + '|' + ($s.malicious + $s.suspicious + $s.undetected + $s.harmless)
    $r.data.attributes.last_analysis_results.PSObject.Properties | Where-Object { $_.Value.category -eq 'malicious' } |
      Select-Object -First 5 | ForEach-Object { '@VTN|' + $_.Name + ': ' + $_.Value.result }
    $vtKnown = $true
  } catch {
    $code = 0; if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode }
    if ($code -eq 404) { '@VT|UNKNOWN' } elseif ($code -eq 429) { '@VT|LIMIT' } else { '@VT|ERR' }
  }
}
# ClamAV loads its whole signature database for each scan (heavy), so only run it when VirusTotal had no answer.
$root = Join-Path $env:ProgramFiles 'ClamAV'
if ($vtKnown) { '@CLAM|SKIP' }
elseif ((Test-Path ""$root\clamscan.exe"") -and (Test-Path ""$root\database\*.c?d"")) {
  $o = & ""$root\clamscan.exe"" --no-summary $path 2>$null | Where-Object { $_ -match ' FOUND$' } | Select-Object -First 1
  if ($o) { '@CLAM|' + ($o -replace '^.*: (.+) FOUND$', '$1') } else { '@CLAM|OK' }
} else { '@CLAM|NA' }";
    const string TrustPs = "param($h, $data) Add-Content (Join-Path $data 'trusted.txt') $h; 'Trusted (won''t be flagged again): ' + $h";

    const string ScanPs = @"
'Updating virus definitions...'
try { Update-MpSignature -ErrorAction Stop } catch { 'Definition update failed (offline?): ' + $_.Exception.Message }
'Scanning. This can take a while...'
Start-MpScan -ScanType {TYPE}
$t = @(Get-MpThreat | Where-Object IsActive)
if ($t.Count) { $t | ForEach-Object { 'Threat found: ' + $_.ThreatName }; Remove-MpThreat; 'All active threats removed.' }
else { 'Scan complete. No active threats.' }";

    const string MaxOnPs = @"
$ids = @({ASR})
# Tamper Protection may refuse these; they are already on by default, so ignore that.
Set-MpPreference -DisableRealtimeMonitoring $false -DisableBehaviorMonitoring $false -DisableIOAVProtection $false -DisableScriptScanning $false -DisableBlockAtFirstSeen $false -MAPSReporting Advanced -SubmitSamplesConsent AlwaysPrompt -ErrorAction SilentlyContinue
# Privacy: Defender asks you before uploading any file to Microsoft (cloud lookups by fingerprint stay on).
Set-MpPreference -CloudBlockLevel HighPlus -CloudExtendedTimeout 50 -PUAProtection Enabled -EnableNetworkProtection Enabled -EnableControlledFolderAccess Enabled
# Every detection, even low-severity or unknown, goes to quarantine, where it can't run or be opened.
Set-MpPreference -LowThreatDefaultAction Quarantine -ModerateThreatDefaultAction Quarantine -HighThreatDefaultAction Quarantine -SevereThreatDefaultAction Quarantine -UnknownThreatDefaultAction Quarantine
Add-MpPreference -AttackSurfaceReductionRules_Ids $ids -AttackSurfaceReductionRules_Actions ($ids | ForEach-Object { 'Enabled' })
# Scan more places, update definitions hourly, quick scan daily.
Set-MpPreference -SignatureUpdateInterval 1 -CheckForSignaturesBeforeRunningScan $true -ScanScheduleDay Everyday -ScanParameters QuickScan -DisableArchiveScanning $false -DisableRemovableDriveScanning $false -DisableEmailScanning $false -DisableScanningMappedNetworkDrivesForFullScan $false -DisableScanningNetworkFiles $false
# Windows hardening: firewall on, SmartScreen on, no SMBv1 (WannaCry-type worms), no AutoRun (USB worms),
# show file extensions (exposes 'invoice.pdf.exe' trojans), LSA protection against password theft (2 = on, no UEFI lock).
Set-NetFirewallProfile -All -Enabled True -DefaultInboundAction Block
$set = { param($k, $n, $v, $t) New-Item $k -Force -ErrorAction SilentlyContinue | Out-Null; Set-ItemProperty $k $n $v -Type $t }
& $set 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' EnableSmartScreen 1 DWord
& $set 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' ShellSmartScreenLevel 'Warn' String
& $set 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' NoDriveTypeAutoRun 255 DWord
& $set 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced' HideFileExt 0 DWord
& $set 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' RunAsPPL 2 DWord
Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force
{LOWCPU}
'Maximum protection is on. Restart your PC to finish turning on LSA protection.'";

    const string MaxOffPs = @"
$ids = @({ASR})
Remove-MpPreference -AttackSurfaceReductionRules_Ids $ids -ErrorAction SilentlyContinue
Set-MpPreference -EnableControlledFolderAccess Disabled -EnableNetworkProtection Disabled -CloudBlockLevel Default
'Maximum protection is off. Defender, firewall, SmartScreen and the other Windows hardening stay on.'";

    const string CleanPs = @"
$files = Get-ChildItem $env:TEMP, ""$env:SystemRoot\Temp"", ""$env:SystemRoot\SoftwareDistribution\Download"", ""$env:LOCALAPPDATA\CrashDumps"" -Recurse -Force -File -ErrorAction SilentlyContinue |
  Where-Object LastWriteTime -lt (Get-Date).AddDays(-1)
$freed = 0; $n = 0
foreach ($f in $files) { try { $len = $f.Length; Remove-Item -LiteralPath $f.FullName -Force -ErrorAction Stop; $freed += $len; $n++ } catch {} }
'Freed {0:N1} MB ({1} files). Files in use were skipped.' -f ($freed / 1MB), $n";

    const string DriversPs = @"
'Searching Windows Update for driver updates...'
$s = New-Object -ComObject Microsoft.Update.Session
$s.ClientApplicationID = 'FreeGuard'
$sr = $s.CreateUpdateSearcher(); $sr.Online = $true
$found = $sr.Search(""IsInstalled=0 and Type='Driver' and IsHidden=0"").Updates
if ($found.Count -eq 0) { 'All drivers are up to date.'; '@NONE'; return }
$c = New-Object -ComObject Microsoft.Update.UpdateColl
foreach ($u in $found) {
  if ($u.EulaAccepted) { 'Found: ' + $u.Title; [void]$c.Add($u) }
  else { 'Needs a license approval, install it from Windows Update: ' + $u.Title }
}
if ($c.Count -eq 0) { '@NONE'; return }
'Downloading ' + $c.Count + ' driver(s)...'
$d = $s.CreateUpdateDownloader(); $d.Updates = $c; [void]$d.Download()
$ready = New-Object -ComObject Microsoft.Update.UpdateColl
foreach ($u in $c) { if ($u.IsDownloaded) { [void]$ready.Add($u) } else { 'Download failed: ' + $u.Title } }
if ($ready.Count -eq 0) { '@FAIL'; return }
'Installing...'
$i = $s.CreateUpdateInstaller(); $i.Updates = $ready; $r = $i.Install()
$names = @{ 2 = 'installed'; 3 = 'installed with errors'; 4 = 'FAILED'; 5 = 'aborted' }
for ($n = 0; $n -lt $ready.Count; $n++) {
  $ur = $r.GetUpdateResult($n)
  '  ' + $ready.Item($n).Title + ': ' + $names[[int]$ur.ResultCode] + $(if ($ur.HResult) { ' (error 0x{0:X8})' -f $ur.HResult })
}
if ($r.RebootRequired) { 'Restart your PC to finish installing drivers.' }
if ($r.ResultCode -ne 2) { '@FAIL' }";

    const string PrivacyPs = @"
$set = { param($k, $n, $v) New-Item $k -Force -ErrorAction SilentlyContinue | Out-Null; Set-ItemProperty $k $n $v -Type DWord }
& $set 'HKCU:\Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo' Enabled 0
& $set 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Privacy' TailoredExperiencesWithDiagnosticDataEnabled 0
& $set 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' PublishUserActivities 0
& $set 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' UploadUserActivities 0
& $set 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection' AllowTelemetry 1   # 1 = required only (0 works on Enterprise only)
Clear-DnsClientCache
'Anti-track settings applied. In your browser, also turn on strict tracking prevention.'";

    const string ListExPs = @"param($q)
$p = Get-MpPreference
$p.ExclusionPath | Where-Object { $_ } | ForEach-Object { 'P|' + $_ }
$p.ExclusionProcess | Where-Object { $_ } | ForEach-Object { 'X|' + $_ }
$p.ExclusionExtension | Where-Object { $_ } | ForEach-Object { 'E|' + $_ }
$ti = @($p.ThreatIDDefaultAction_Ids); $ta = @($p.ThreatIDDefaultAction_Actions)
for ($i = 0; $i -lt $ti.Count; $i++) { if ($ti[$i] -and $ta[$i] -eq 6) { 'A|' + $ti[$i] } }
Get-MpThreat | ForEach-Object { 'T|' + $_.ThreatID + '|' + $_.ThreatName }
$tf = Join-Path (Split-Path $q) 'trusted.txt'
if (Test-Path $tf) { Get-Content $tf | Where-Object { $_ } | ForEach-Object { 'H|' + $_ } }
$idx = Join-Path $q 'index.txt'
if (Test-Path $idx) { Get-Content $idx | Where-Object { $_ } | ForEach-Object { $d, $o = $_ -split ' <- ', 2; if (Test-Path -LiteralPath $d) { 'Q|' + $d + '|' + $o } } }";

    // Values reach PowerShell as parameters, never pasted into script text, so a crafted file name can't inject code.
    const string AddExPs = "param($v) Add-MpPreference -ExclusionPath $v; 'Excluded from scanning: ' + $v";
    const string RemoveExPs = @"param($t, $v, $data)
switch ($t) {
  'P' { Remove-MpPreference -ExclusionPath $v }      'X' { Remove-MpPreference -ExclusionProcess $v }
  'E' { Remove-MpPreference -ExclusionExtension $v } 'A' { Remove-MpPreference -ThreatIDDefaultAction_Ids $v }
  'H' { $tf = Join-Path $data 'trusted.txt'; Set-Content $tf (@(Get-Content $tf) | Where-Object { $_ -ne $v }) }
}
'Exception removed: ' + $v";
    const string AllowPs = @"param($id, $name)
Add-MpPreference -ThreatIDDefaultAction_Ids $id -ThreatIDDefaultAction_Actions Allow
'Allowed: ' + $name
& (Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe') -Restore -Name $name -All";

    // Lines starting with '@' are machine-readable results for the app, not shown in the log.
    const string ClamPs = @"param($dir)
$root = Join-Path $env:ProgramFiles 'ClamAV'
if (-not (Test-Path ""$root\clamscan.exe"")) {
  'Installing ClamAV (free, open-source, by Cisco Talos)...'
  winget install --id Cisco.ClamAV -e --source winget --silent --accept-package-agreements --accept-source-agreements --disable-interactivity | Out-Null
  if (-not (Test-Path ""$root\clamscan.exe"")) { 'ClamAV install failed. Get it from https://www.clamav.net/downloads'; return }
} else {
  'Checking for ClamAV updates...'
  winget upgrade --id Cisco.ClamAV -e --source winget --silent --accept-package-agreements --accept-source-agreements --disable-interactivity | Out-Null
}
$conf = ""$root\freshclam.conf""
if (-not (Test-Path $conf)) { (Get-Content ""$root\conf_examples\freshclam.conf.sample"") -replace '^Example', '#Example' | Set-Content $conf -Encoding Ascii }
New-Item ""$root\database"" -ItemType Directory -Force | Out-Null
'Updating ClamAV signatures (first time is a large download)...'
& ""$root\freshclam.exe"" 2>&1 | Select-Object -Last 2 | ForEach-Object { '  ' + $_ }
'Scanning ' + $dir + ' with ClamAV...'
$hits = @(& ""$root\clamscan.exe"" -r -i --no-summary $dir 2>$null | Where-Object { $_ -match ' FOUND$' })
if (-not $hits.Count) { 'ClamAV: no threats found.'; return }
foreach ($h in $hits) { 'ClamAV found: ' + $h; '@HIT|' + ($h -replace ': [^:]+ FOUND$', '') }";

    // Quarantine lives in the install folder (Program Files: users and malware can't pre-create or edit it), locked to
    // Admins/SYSTEM by SID so it works on any Windows language. index.txt maps quarantined -> original path.
    const string QuarPs = @"param([string[]]$files, $q)
if (-not (Test-Path $q)) { New-Item $q -ItemType Directory -Force | Out-Null }
icacls $q /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
foreach ($f in $files) {
  $dest = Join-Path $q ([guid]::NewGuid().ToString() + '.quarantine')
  try { Move-Item -LiteralPath $f -Destination $dest -ErrorAction Stop; Add-Content (Join-Path $q 'index.txt') ($dest + ' <- ' + $f); 'Quarantined: ' + $f; '@Q|' + $dest }
  catch { 'Could not quarantine ' + $f + ': ' + $_.Exception.Message }
}";

    const string RestorePs = "param($d, $o) Move-Item -LiteralPath $d -Destination $o; 'Restored: ' + $o";

    // Only the SHA-256 fingerprint is sent, never the file.
    const string VtPs = @"param($key, $path)
$h = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
try { $r = Invoke-RestMethod ('https://www.virustotal.com/api/v3/files/' + $h) -Headers @{ 'x-apikey' = $key } }
catch {
  $code = 0; if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode }
  if ($code -eq 404) { 'VirusTotal has never seen this file.'; '@NOTFOUND'; return }
  if ($code -eq 401) { '@BADKEY'; return }
  if ($code -eq 429) { 'VirusTotal free limit reached (4 lookups a minute, 500 a day). Try again shortly.'; return }
  throw
}
$s = $r.data.attributes.last_analysis_stats
$bad = $s.malicious + $s.suspicious
'VirusTotal: ' + $bad + ' of ' + ($bad + $s.undetected + $s.harmless) + ' engines flag this file.'
$r.data.attributes.last_analysis_results.PSObject.Properties | Where-Object { $_.Value.category -in 'malicious', 'suspicious' } |
  Select-Object -First 8 | ForEach-Object { '  ' + $_.Name + ': ' + $_.Value.result }
'Full report: https://www.virustotal.com/gui/file/' + $h";

    static readonly string ClamExe = System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"ClamAV\clamscan.exe");
    static readonly string VtKeyFile = System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), @"FreeGuard\vt.key");
    // Opt-in marker: automatic VirusTotal lookups of new downloads (off by default).
    static readonly string VtAutoFile = System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), @"FreeGuard\vt.auto");

    // Data folder (quarantine, trusted list, startup marker): Admins/SYSTEM only, so malware can't edit it.
    const string LockDataPs = @"param($d)
New-Item $d -ItemType Directory -Force | Out-Null
icacls $d /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null";

    // File types worth a second opinion when they land in Downloads or on the Desktop.
    static readonly HashSet<string> Risky = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
        ".exe", ".msi", ".msix", ".appx", ".dll", ".scr", ".com", ".pif", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse",
        ".wsf", ".hta", ".jar", ".lnk", ".iso", ".img", ".vhd", ".zip", ".rar", ".7z", ".cab", ".docm", ".xlsm", ".pptm", ".reg" };

    readonly Window w;
    readonly string exe, dataDir, quarDir;
    readonly bool installed;
    readonly TextBox log;
    readonly FrameworkElement cards, busy, refresh, stop;
    readonly PasswordBox pwd;
    readonly WinForms.NotifyIcon tray;
    readonly List<object> keepAlive = new List<object>();   // watchers must not be garbage-collected
    readonly System.Collections.Concurrent.BlockingCollection<string> queue = new System.Collections.Concurrent.BlockingCollection<string>();
    readonly Dictionary<string, DateTime> seen = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
    readonly Dictionary<string, DateTime> alerted = new Dictionary<string, DateTime>();
    DateTime lastVt = DateTime.MinValue;
    volatile PowerShell current;
    bool exiting, hintShown, defenderOffAlarm;

    public Ui(Window win, string exePath)
    {
        w = win;
        exe = exePath;
        dataDir = System.IO.Path.Combine(System.IO.Path.GetDirectoryName(exe), "Data");
        quarDir = System.IO.Path.Combine(dataDir, "Quarantine");
        installed = exe.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), StringComparison.OrdinalIgnoreCase);
        log = (TextBox)w.FindName("Log");
        cards = (FrameworkElement)w.FindName("Cards");
        busy = (FrameworkElement)w.FindName("Busy");
        refresh = (FrameworkElement)w.FindName("BtnRefresh");
        pwd = (PasswordBox)w.FindName("Pwd");
        stop = (FrameworkElement)w.FindName("BtnStop");

        On(w, "BtnStop", Stop);
        On(w, "BtnRefresh", Refresh);
        On(w, "BtnQuick", () => Scan("QuickScan"));
        On(w, "BtnFull", () => Scan("FullScan"));
        On(w, "BtnOffline", Offline);
        On(w, "BtnClam", Clam);
        On(w, "BtnVt", VirusTotal);
        On(w, "BtnMaxOn", MaxOn);
        On(w, "BtnMaxOff", MaxOff);
        On(w, "BtnExceptions", Exceptions);
        On(w, "BtnClean", Clean);
        On(w, "BtnDrivers", Drivers);
        On(w, "BtnPrivacy", Privacy);
        On(w, "BtnBreach", Breach);
        pwd.KeyDown += async (s, e) => { if (e.Key == Key.Enter) await Breach(); };
        On(w, "BtnEmail", () => Open("https://haveibeenpwned.com/"));
        On(w, "BtnVpn", () => Open("ms-settings:network-vpn"));
        On(w, "BtnProton", () => Open("https://protonvpn.com/free-vpn"));
        On(w, "BtnTamper", () => Open("windowsdefender://threatsettings"));
        On(w, "BtnRealtime", ToggleRealtime);
        w.Loaded += async (s, e) => await Refresh();

        // Closing the window only hides it: protection keeps running in the tray.
        w.Closing += (s, e) =>
        {
            if (exiting) return;
            e.Cancel = true;
            w.Hide();
            if (!hintShown) { hintShown = true; tray.ShowBalloonTip(4000, "FreeGuard", "Still protecting in the background. Double-click the tray icon to open.", WinForms.ToolTipIcon.Info); }
        };

        tray = new WinForms.NotifyIcon { Icon = System.Drawing.Icon.ExtractAssociatedIcon(exe), Text = "FreeGuard: protecting", Visible = true };
        tray.DoubleClick += (s, e) => ShowWindow();
        var menu = new WinForms.ContextMenuStrip();
        menu.Items.Add("Open FreeGuard", null, (s, e) => ShowWindow());
        menu.Items.Add("Quick scan", null, async (s, e) => { ShowWindow(); await Scan("QuickScan"); });
        menu.Items.Add("-");
        var startup = new WinForms.ToolStripMenuItem("Start with Windows");
        startup.Click += async (s, e) => await ToggleStartup();
        var vtAuto = new WinForms.ToolStripMenuItem("Check new downloads on VirusTotal");
        vtAuto.Click += (s, e) => ToggleVtAuto();
        menu.Items.Add(startup);
        menu.Items.Add(vtAuto);
        menu.Items.Add("-");
        menu.Items.Add("Exit", null, (s, e) => Exit());
        menu.Opening += (s, e) => { startup.Checked = StartupOn; vtAuto.Checked = System.IO.File.Exists(VtAutoFile); };
        tray.ContextMenuStrip = menu;

        Print("FreeGuard ready. Engines: Microsoft Defender (real-time), ClamAV and VirusTotal (second opinion).");
        StartMonitor();
    }

    // ---- Startup (no installer: a toggle in the tray menu) ----

    string StartupMarker { get { return System.IO.Path.Combine(dataDir, "startup.on"); } }
    bool StartupOn { get { return System.IO.File.Exists(StartupMarker); } }

    async Task ToggleStartup()
    {
        if (StartupOn)
        {
            System.IO.File.Delete(StartupMarker);
            await Run(RemoveTaskPs, true);
            Print("FreeGuard will no longer start with Windows.");
            return;
        }
        // The startup task runs with admin rights. If this folder were writable without admin rights,
        // malware could swap FreeGuard.exe and get admin. Program Files is admin-only.
        if (!installed)
        {
            Ask("To start with Windows, first move the whole FreeGuard folder into C:\\Program Files.\n\n" +
                "Reason: FreeGuard then runs with admin rights at sign-in. In a folder your normal account can change, " +
                "malware could replace FreeGuard.exe and get those admin rights.\n\nOpen Program Files now?");
            Open(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles));
            return;
        }
        await Run(TaskPs, true, exe);
        System.IO.File.WriteAllText(StartupMarker, "");
        Print("FreeGuard now starts with Windows, in the background, with a 5-minute watchdog.");
    }

    void ToggleVtAuto()
    {
        if (System.IO.File.Exists(VtAutoFile)) { System.IO.File.Delete(VtAutoFile); Print("New downloads are no longer looked up on VirusTotal."); return; }
        if (VtKey() == null) return;
        if (!Ask("Look up new downloads on VirusTotal automatically?\n\n" +
                 "Only each file's SHA-256 fingerprint is sent, never the file or its name. VirusTotal (owned by Google) will see " +
                 "the fingerprint, your IP address and your API key. You can turn this off from the tray menu.")) return;
        System.IO.File.WriteAllText(VtAutoFile, "");
        Print("New downloads will be looked up on VirusTotal (fingerprint only).");
    }

    public void ShowWindow()
    {
        w.Show();
        if (w.WindowState == WindowState.Minimized) w.WindowState = WindowState.Normal;
        w.Activate();
    }

    void Exit()
    {
        if (!Ask("Close FreeGuard?\n\nReal-time Microsoft Defender protection stays on, but FreeGuard's alerts and second-opinion checks stop " +
                 "until it restarts by itself (within 5 minutes, or at your next sign-in).")) return;
        exiting = true;
        tray.Visible = false;
        Application.Current.Shutdown();
    }

    static void Chime()
    {
        try { new System.Media.SoundPlayer(System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), @"Media\Alarm01.wav")).Play(); }
        catch { System.Media.SystemSounds.Exclamation.Play(); }
    }

    static Brush BrushOf(string color) { return (Brush)new BrushConverter().ConvertFromString(color); }

    // ---- Background protection ----

    void StartMonitor()
    {
        // 1. Every Microsoft Defender detection, including real-time blocks.
        try
        {
            var q = new EventLogQuery("Microsoft-Windows-Windows Defender/Operational", PathType.LogName, "*[System[(EventID=1116)]]");
            var watcher = new EventLogWatcher(q);
            watcher.EventRecordWritten += (s, e) => { if (e.EventRecord != null) try { OnDefender(e.EventRecord); } catch (Exception ex) { Print("x " + ex.Message); } };
            watcher.Enabled = true;
            keepAlive.Add(watcher);
        }
        catch (Exception ex) { Print("x Can't watch Defender detections: " + ex.Message); }

        // 2. New risky files in Downloads and on the Desktop get a second opinion.
        foreach (var dir in new HashSet<string>(StringComparer.OrdinalIgnoreCase) { DownloadsDir(), Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory) })
        {
            if (!System.IO.Directory.Exists(dir)) continue;
            var fw = new System.IO.FileSystemWatcher(dir) { IncludeSubdirectories = true, InternalBufferSize = 65536,
                NotifyFilter = System.IO.NotifyFilters.FileName | System.IO.NotifyFilters.LastWrite };
            fw.Created += (s, e) => Enqueue(e.FullPath);
            fw.Renamed += (s, e) => Enqueue(e.FullPath);   // finished browser downloads arrive as a rename
            fw.EnableRaisingEvents = true;
            keepAlive.Add(fw);
        }
        new Thread(Worker) { IsBackground = true, Name = "FreeGuard monitor", Priority = ThreadPriority.Lowest }.Start();

        // 3. Every 5 minutes: alarm if Defender was switched off, and restore our startup task if something deleted it.
        var timer = new DispatcherTimer { Interval = TimeSpan.FromMinutes(5) };
        timer.Tick += (s, e) => Guard();
        timer.Start();
        keepAlive.Add(timer);
        Guard();

        // 4. Keep Defender's own scanning light (re-applied each start in case something reset it).
        Task.Run(() => { RunSync(LockDataPs, true, false, dataDir); RunSync(LowCpuPs, true, false); });
    }

    internal const string LowCpuPs = "Set-MpPreference -ScanAvgCPULoadFactor 20 -EnableLowCpuPriority $true -ScanOnlyIfIdleEnabled $true -DisableCpuThrottleOnIdleScans $false";

    [DllImport("shell32.dll")] static extern int SHGetKnownFolderPath([MarshalAs(UnmanagedType.LPStruct)] Guid id, uint flags, IntPtr token, out IntPtr path);

    // The real Downloads folder, even if it was moved to another drive.
    internal static string DownloadsDir()
    {
        IntPtr p;
        if (SHGetKnownFolderPath(new Guid("374DE290-123F-4565-9164-39C4925E467B"), 0, IntPtr.Zero, out p) == 0)
        {
            var s = Marshal.PtrToStringUni(p);
            Marshal.FreeCoTaskMem(p);
            return s;
        }
        return System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");
    }

    void Enqueue(string path)
    {
        if (Risky.Contains(System.IO.Path.GetExtension(path))) queue.Add(path);
    }

    // Cheap check (one WMI query + one registry read, no PowerShell), so it costs next to no CPU.
    void Guard()
    {
        bool? rtp = null;
        try
        {
            using (var q = new System.Management.ManagementObjectSearcher(@"root\Microsoft\Windows\Defender", "SELECT RealTimeProtectionEnabled FROM MSFT_MpComputerStatus"))
                foreach (var o in q.Get()) rtp = (bool)o["RealTimeProtectionEnabled"];
        }
        catch { }
        if (rtp == false && !defenderOffAlarm)
        {
            defenderOffAlarm = true;
            Chime();
            tray.ShowBalloonTip(8000, "FreeGuard: protection is OFF", "Microsoft Defender real-time protection was turned off. Turn it back on in Windows Security.", WinForms.ToolTipIcon.Error);
            ShowWindow();
            Refresh();
        }
        else if (rtp == true) defenderOffAlarm = false;

        if (installed && StartupOn)   // only re-create it if you turned startup on
            using (var k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\FreeGuard"))
                if (k == null)
                {
                    Print("! FreeGuard's startup task was missing. Restored it.");
                    Task.Run(() => RunSync(TaskPs, true, false, exe));
                }
    }

    void OnDefender(EventRecord record)
    {
        var d = new Dictionary<string, string>();
        foreach (var e in System.Xml.Linq.XDocument.Parse(record.ToXml()).Descendants())
            if (e.Name.LocalName == "Data" && e.Attribute("Name") != null) d[e.Attribute("Name").Value] = e.Value;
        Func<string, string> g = k => d.ContainsKey(k) ? d[k] : "";

        // Path looks like "file:_C:\a.zip; file:_C:\a.zip.crdownload; process:_pid:..."
        var files = new List<string>();
        foreach (var part in g("Path").Split(';'))
        {
            var p = part.Trim();
            int i = p.IndexOf(":_");
            if (p.StartsWith("file:_") || p.StartsWith("containerfile:_")) files.Add(p.Substring(i + 2));
        }
        var main = files.Find(f => f.IndexOf(@"\Cache\", StringComparison.OrdinalIgnoreCase) < 0 && !f.EndsWith(".crdownload")) ?? (files.Count > 0 ? files[0] : "(not a file)");

        // Defender logs one detection per program that touches the file (browser, other scanners...): alert once.
        lock (alerted)
        {
            var dedupeKey = g("Threat Name") + "|" + main;
            DateTime when;
            if (alerted.TryGetValue(dedupeKey, out when) && DateTime.Now - when < TimeSpan.FromMinutes(10)) return;
            alerted[dedupeKey] = DateTime.Now;
        }

        var f0 = new Finding
        {
            Source = "Defender", Dangerous = true, Path = main, AllPaths = files.Count > 1 ? string.Join("\n", files) : null,
            Name = g("Threat Name"), Category = g("Category Name"), Severity = g("Severity Name"), Process = g("Process Name"), ThreatId = g("Threat ID"),
            Verdict = "Microsoft Defender blocked this file. It can't run or be opened."
        };
        f0.Engines.Add("Microsoft Defender: " + f0.Name);
        f0.Engines.Add("ClamAV, VirusTotal: not needed. Defender locked the file the instant it was found, so no other program (including other scanners) can read it.");
        Print("! Defender blocked " + f0.Name + " in " + main);
        w.Dispatcher.BeginInvoke(new Action(() => ShowAlert(f0)));
    }

    void Worker()
    {
        foreach (var path in queue.GetConsumingEnumerable())
        {
            try { Check(path); }
            catch (Exception ex) { Print("x Monitor: " + ex.Message); }
        }
    }

    void Check(string path)
    {
        DateTime last;
        if (seen.TryGetValue(path, out last) && DateTime.Now - last < TimeSpan.FromMinutes(2)) return;
        seen[path] = DateTime.Now;

        // Wait until the file is fully written (downloads, extraction).
        for (int i = 0; ; i++)
        {
            if (!System.IO.File.Exists(path)) return;
            try { using (System.IO.File.Open(path, System.IO.FileMode.Open, System.IO.FileAccess.Read, System.IO.FileShare.None)) break; }
            catch (UnauthorizedAccessException) { return; }
            catch (System.IO.IOException ex)
            {
                int code = ex.HResult & 0xFFFF;
                if (code == 225 || code == 226) return;   // ERROR_VIRUS_INFECTED / _DELETED: Defender has it, its alert covers this
                if (i > 120) return;
                Thread.Sleep(1000);
            }
        }

        var key = System.IO.File.Exists(VtAutoFile) ? StoredVtKey() : null;   // opt-in only
        if (key != null)   // free VirusTotal key: 4 lookups a minute
        {
            var wait = lastVt.AddSeconds(16) - DateTime.Now;
            if (wait > TimeSpan.Zero) Thread.Sleep(wait);
            lastVt = DateTime.Now;
        }
        var lines = RunSync(VerifyPs, true, false, path, key ?? "", dataDir);
        Func<string, string> get = tag => { var l = lines.Find(x => x.Trim().StartsWith(tag)); return l == null ? null : l.Trim().Substring(tag.Length); };
        if (lines.Exists(l => l.Trim() == "@TRUSTED")) return;
        var hash = get("@HASH|");
        if (hash == null) return;

        var f = new Finding { Source = "Monitor", Path = path, Hash = hash, Signer = get("@SIG|") };
        f.Engines.Add("Microsoft Defender: no detection (real-time protection let it through)");
        var clam = get("@CLAM|");
        bool clamHit = clam != null && clam != "OK" && clam != "NA" && clam != "SKIP";
        f.Engines.Add("ClamAV: " + (clam == "NA" ? "not installed (use Second opinion > ClamAV scan once to set it up)"
                                  : clam == "SKIP" ? "not needed (VirusTotal already checked it with 70+ engines)"
                                  : clamHit ? "DETECTED " + clam : "clean"));
        int mal = 0, susp = 0;
        var vt = get("@VT|");
        if (vt == null || vt == "NA") f.Engines.Add("VirusTotal: no API key yet (use Second opinion > VirusTotal once to add it)");
        else if (vt == "UNKNOWN") f.Engines.Add("VirusTotal: never seen this file before (new or rare files are riskier)");
        else if (vt == "LIMIT" || vt == "ERR") f.Engines.Add("VirusTotal: couldn't check right now");
        else
        {
            var p = vt.Split('|');
            int.TryParse(p[0], out mal); int.TryParse(p[1], out susp);
            f.Engines.Add("VirusTotal: " + (mal + susp) + " of " + p[2] + " engines flag it");
            foreach (var l in lines) if (l.Trim().StartsWith("@VTN|")) f.Engines.Add("    " + l.Trim().Substring(5));
        }

        f.Dangerous = clamHit || mal >= 2;
        bool suspicious = !f.Dangerous && (mal == 1 || susp > 0);
        if (!f.Dangerous && !suspicious)
        {
            Print("Checked " + System.IO.Path.GetFileName(path) + ": clean.");
            return;
        }
        f.Name = clamHit ? clam : mal > 0 ? "Flagged by " + mal + " VirusTotal engine(s)" : "Suspicious (VirusTotal)";
        if (f.Dangerous)
        {
            var q = RunSync(QuarPs, true, false, (object)new[] { path }, quarDir);
            var dest = q.Find(x => x.Trim().StartsWith("@Q|"));
            if (dest != null) f.QuarantinedTo = dest.Trim().Substring(3);
            f.Verdict = f.QuarantinedTo != null ? "Other antivirus engines say this is dangerous. FreeGuard quarantined it: it can't run or be opened."
                                                : "Other antivirus engines say this is dangerous, but it couldn't be moved. Don't open it.";
        }
        else f.Verdict = "One engine flagged this file. That's often a false positive, but don't open it unless you trust where it came from.";
        Print("! " + f.Name + ": " + path);
        w.Dispatcher.BeginInvoke(new Action(() => ShowAlert(f)));
    }

    static string FileKind(string path)
    {
        var ext = System.IO.Path.GetExtension(path).ToLowerInvariant();
        switch (ext)
        {
            case ".exe": case ".msi": case ".msix": case ".appx": case ".scr": case ".com": case ".pif": return "Program (" + ext + ")";
            case ".dll": return "Program library (" + ext + ")";
            case ".bat": case ".cmd": case ".ps1": case ".vbs": case ".vbe": case ".js": case ".jse": case ".wsf": case ".hta": return "Script (" + ext + ")";
            case ".zip": case ".rar": case ".7z": case ".cab": case ".iso": case ".img": case ".vhd": return "Archive or disk image (" + ext + ")";
            case ".docm": case ".xlsm": case ".pptm": return "Office file with macros (" + ext + ")";
            case ".lnk": return "Shortcut (" + ext + ")";
            case ".jar": return "Java program (" + ext + ")";
            case ".reg": return "Registry file (" + ext + ")";
            default: return ext.Length > 0 ? ext.TrimStart('.').ToUpperInvariant() + " file" : "File";
        }
    }

    static void Fact(Grid g, string label, string value)
    {
        if (string.IsNullOrEmpty(value)) return;
        int r = g.RowDefinitions.Count;
        g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        var l = new TextBlock { Text = label, Foreground = BrushOf("#8A90A2"), Margin = new Thickness(0, 0, 16, 8) };
        var v = new TextBox { Text = value, TextWrapping = TextWrapping.Wrap, IsReadOnly = true, BorderThickness = new Thickness(0),
                              Background = Brushes.Transparent, Foreground = BrushOf("#E7E9EE"), Margin = new Thickness(0, 0, 0, 8) };
        Grid.SetRow(l, r); Grid.SetRow(v, r); Grid.SetColumn(v, 1);
        g.Children.Add(l); g.Children.Add(v);
    }

    void ShowAlert(Finding f)
    {
        var a = Program.Load<Window>("Alert.xaml");
        Program.DarkTitle(a);
        ((Ellipse)a.FindName("Dot")).Fill = BrushOf(f.Dangerous ? "#FF5C6C" : "#F2C94C");
        ((TextBlock)a.FindName("Headline")).Text = f.Dangerous ? "Dangerous file found" : "Suspicious file found";
        ((TextBlock)a.FindName("Verdict")).Text = f.Verdict;
        var g = (Grid)a.FindName("Facts");
        Fact(g, "File", System.IO.Path.GetFileName(f.Path));
        Fact(g, "Location", System.IO.Path.GetDirectoryName(f.Path));
        Fact(g, "Type", FileKind(f.Path));
        Fact(g, "Threat", f.Name + (string.IsNullOrEmpty(f.Category) ? "" : "  ·  " + f.Category) + (string.IsNullOrEmpty(f.Severity) ? "" : "  ·  severity: " + f.Severity));
        Fact(g, "Publisher", f.Signer);
        Fact(g, "Opened by", f.Process);
        Fact(g, "Also seen at", f.AllPaths);
        Fact(g, "Checked by", string.Join("\n", f.Engines));
        Fact(g, "Trust it?", f.Dangerous ? "No. Keep it blocked unless you are certain this is a false positive."
                                         : "Only if you know and trust where it came from.");

        var keep = (Button)a.FindName("BtnKeep");
        var trust = (Button)a.FindName("BtnTrust");
        var info = (Button)a.FindName("BtnInfo");
        bool inQuarantine = f.Source == "Defender" || f.QuarantinedTo != null;
        keep.Content = inQuarantine ? "Keep blocked" : "Quarantine it";
        keep.Click += async (s, e) =>
        {
            if (!inQuarantine) await Run(QuarPs, false, (object)new[] { f.Path }, quarDir);
            a.Close();
        };
        trust.Click += async (s, e) =>
        {
            if (!Ask("Trust \"" + System.IO.Path.GetFileName(f.Path) + "\"?\n\nIt will be " + (inQuarantine ? "restored and " : "") +
                     "allowed from now on. Only do this if you're sure it's safe.")) return;
            if (f.Source == "Defender") await Run(AllowPs, false, f.ThreatId, f.Name);
            else
            {
                if (f.QuarantinedTo != null) await Run(RestorePs, false, f.QuarantinedTo, f.Path);
                await Run(TrustPs, false, f.Hash, dataDir);
            }
            a.Close();
        };
        info.Click += (s, e) => Open(f.Source == "Defender"
            ? "https://www.microsoft.com/en-us/wdsi/threats/malware-encyclopedia-description?Name=" + Uri.EscapeDataString(f.Name)
            : "https://www.virustotal.com/gui/file/" + f.Hash);
        ((Button)a.FindName("BtnFolder")).Click += (s, e) => System.Diagnostics.Process.Start("explorer.exe", "\"" + System.IO.Path.GetDirectoryName(f.Path) + "\"");

        Chime();
        a.Show();
        a.Activate();
    }

    static void On(Window win, string name, Func<Task> action)
    {
        ((Button)win.FindName(name)).Click += async (s, e) => await action();
    }

    static Task Open(string target) { System.Diagnostics.Process.Start(target); return Task.FromResult(0); }

    void Print(string text)
    {
        w.Dispatcher.BeginInvoke(new Action(() => { log.AppendText(text + "\n"); log.ScrollToEnd(); }));
    }

    void SetBusy(bool on)
    {
        cards.IsEnabled = refresh.IsEnabled = !on;
        busy.Visibility = on ? Visibility.Visible : Visibility.Hidden;
        stop.Visibility = on ? Visibility.Visible : Visibility.Collapsed;
        stop.IsEnabled = true;
    }

    async Task Stop()
    {
        stop.IsEnabled = false;
        Print("Stopping...");
        await Task.Run(() =>
        {
            // Cancel Defender's scan first so Start-MpScan returns, then stop our pipeline.
            try
            {
                var mp = System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"Windows Defender\MpCmdRun.exe");
                using (var c = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(mp, "-Scan -Cancel") { CreateNoWindow = true, UseShellExecute = false }))
                    c.WaitForExit(15000);
            }
            catch (Exception ex) { Print("x " + ex.Message); }
            foreach (var name in new[] { "clamscan", "freshclam" })
                foreach (var pr in System.Diagnostics.Process.GetProcessesByName(name)) try { pr.Kill(); } catch { }
            var ps = current;
            if (ps != null) ps.Stop();
        });
    }

    bool Ask(string message)
    {
        // The main window may be hidden in the tray: attach to whichever FreeGuard window is active instead.
        Window owner = null;
        foreach (Window x in Application.Current.Windows) if (x.IsActive) owner = x;
        if (owner == null && w.IsVisible) owner = w;
        var r = owner != null
            ? MessageBox.Show(owner, message, "FreeGuard", MessageBoxButton.YesNo, MessageBoxImage.Question)
            : MessageBox.Show(message, "FreeGuard", MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No, MessageBoxOptions.DefaultDesktopOnly);
        return r == MessageBoxResult.Yes;
    }

    // For user actions: shows busy state, can be stopped.
    async Task<List<string>> Run(string script, bool quiet = false, params object[] args)
    {
        SetBusy(true);
        try { return await Task.Run(() => RunSync(script, quiet, true, args)); }
        finally { SetBusy(false); }
    }

    // track = false for background checks, so Stop never cancels them.
    List<string> RunSync(string script, bool quiet, bool track, params object[] args)
    {
        try
        {
            return Ps.Run(script, quiet ? (Action<string>)null : Print, Print,
                          track ? (Action<PowerShell>)(p => current = p) : null, args);
        }
        catch (PipelineStoppedException) { Print("Stopped."); }
        catch (Exception ex) { Print("x " + ex.Message); }
        return new List<string>();
    }

    void SetStatus(string color, string title, string sub)
    {
        ((Ellipse)w.FindName("Dot")).Fill = (Brush)new BrushConverter().ConvertFromString(color);
        ((TextBlock)w.FindName("Status")).Text = title;
        ((TextBlock)w.FindName("StatusSub")).Text = sub;
    }

    async Task Refresh()
    {
        var lines = await Run(StatusPs.Replace("{ASR}", AsrIds), true);
        string last = "";
        foreach (var l in lines) if (l.Trim().Length > 0) last = l.Trim();
        var p = last.Split('|');
        var tamperBtn = (FrameworkElement)w.FindName("BtnTamper");
        if (p.Length < 6)
        {
            SetStatus("#F2C94C", "Microsoft Defender unavailable", "Another antivirus may be installed, or Defender is turned off.");
            return;
        }
        bool rtp = p[0] == "True", cfa = p[2] == "1", net = p[4] == "1", tamper = p[5] == "True";
        int age, asr;
        int.TryParse(p[1], out age);
        int.TryParse(p[3], out asr);
        tamperBtn.Visibility = tamper ? Visibility.Collapsed : Visibility.Visible;
        rtpOn = rtp;
        ((Button)w.FindName("BtnRealtime")).Content = rtp ? "Real-time: On" : "Real-time: Off";
        string sub = string.Format("Definitions {0} day(s) old  ·  Tamper protection {5}  ·  Ransomware shield {1}  ·  Exploit rules {2}/{3}  ·  Network protection {4}",
            age, cfa ? "on" : "off", asr, AsrCount, net ? "on" : "off", tamper ? "on" : "OFF");
        if (!rtp) SetStatus("#FF5C6C", "At risk: real-time protection is off", "Turn it on in Windows Security > Virus & threat protection.  ·  " + sub);
        else if (!tamper) SetStatus("#F2C94C", "Turn on Tamper Protection so malware can't switch Defender off", sub);
        else if (cfa && net && asr >= AsrCount) SetStatus("#3DDC97", "Maximum protection", sub);
        else SetStatus("#F2C94C", "Protected. Enable Max protection for full coverage", sub);
    }

    bool rtpOn = true;

    async Task ToggleRealtime()
    {
        bool turnOn = !rtpOn;
        if (!turnOn && !Ask("Turn OFF real-time protection?\n\nNew and opened files won't be checked for viruses until you turn it back on. " +
                            "Windows turns it back on by itself after a while."))
            return;
        if (!turnOn) defenderOffAlarm = true;   // you chose this, so the watchdog shouldn't alarm
        await Run("Set-MpPreference -DisableRealtimeMonitoring $" + (turnOn ? "false" : "true"), true);
        await Refresh();
        if (rtpOn != turnOn)
        {
            // Tamper Protection blocks programs (malware and FreeGuard alike) from changing this; only Windows Security's own switch can.
            Ask("Tamper Protection only lets Windows Security change this setting.\n\n" +
                "Windows Security will open: flip \"Real-time protection\" " + (turnOn ? "on" : "off") + ", then click Refresh here.");
            Open("windowsdefender://threatsettings");
        }
        else Print("Real-time protection is now " + (turnOn ? "on." : "OFF."));
    }

    async Task Scan(string type)
    {
        if (type == "FullScan" && !Ask("A full scan checks every file and can take an hour or more. Start it?")) return;
        Print(type == "QuickScan" ? "--- Quick scan ---" : "--- Full scan ---");
        await Run(ScanPs.Replace("{TYPE}", type));
        await Refresh();
    }

    async Task Offline()
    {
        if (!Ask("Your PC will restart now and Defender will scan before Windows loads (finds rootkits). Save your work first. Restart now?")) return;
        await Run("Start-MpWDOScan");
    }

    async Task MaxOn()
    {
        if (!Ask("Turn on maximum protection?\n\n" +
                 "- Ransomware shield: unknown apps can't change Documents, Pictures, Desktop, etc.\n" +
                 "- 17 attack rules against trojans, RATs, macro, script and USB malware, LSASS password theft\n" +
                 "- Network protection: blocks malicious sites and RAT command servers\n" +
                 "- Suspicious files (any threat level) are quarantined: locked so they can't run or be opened\n" +
                 "- Strictest cloud blocking, blocks unwanted apps (PUA)\n" +
                 "- Hourly definition updates, daily quick scan, scans archives, USB drives, email and network files\n" +
                 "- Firewall and SmartScreen forced on, SMBv1 and USB AutoRun off, file extensions shown, LSA password protection\n\n" +
                 "False positive? Restore it from Exceptions > Detected threats.\n" +
                 "If a trusted app gets blocked, allow it in Windows Security > Ransomware protection, or click Disable here.")) return;
        Print("--- Max protection ---");
        await Run(MaxOnPs.Replace("{ASR}", AsrIds).Replace("{LOWCPU}", LowCpuPs));
        await Refresh();
    }

    async Task MaxOff()
    {
        if (!Ask("Turn off the ransomware shield, attack rules and network protection?")) return;
        await Run(MaxOffPs.Replace("{ASR}", AsrIds));
        await Refresh();
    }

    async Task Clean()
    {
        if (!Ask("Permanently delete temp files, update cache and crash dumps older than 1 day?")) return;
        bool bin = Ask("Also empty the Recycle Bin? This cannot be undone.");
        Print("--- Cleanup ---");
        await Run(CleanPs + (bin ? "\nClear-RecycleBin -Force -ErrorAction SilentlyContinue; 'Recycle Bin emptied.'" : ""));
    }

    async Task Drivers()
    {
        if (!Ask("Search Windows Update for driver updates and install them?")) return;
        Print("--- Driver updater ---");
        var lines = await Run(DriversPs);
        if (lines.Exists(l => l.Trim() == "@NONE" || l.Trim() == "@FAIL") &&
            Ask("Some drivers (for example from your PC or graphics card maker) only show up in Windows Update's \"Optional updates\" page. Open it?"))
            Open("ms-settings:windowsupdate-optionalupdates");
    }

    async Task Privacy()
    {
        if (!Ask("Turn off advertising ID, tailored ads and activity history, set diagnostic data to the minimum and clear the DNS cache?")) return;
        Print("--- Anti-track ---");
        await Run(PrivacyPs);
    }

    async Task Breach()
    {
        var pw = pwd.Password;
        pwd.Clear();
        if (pw.Length == 0) { Print("BreachGuard: type a password first."); return; }
        var h = Core.Sha1Hex(pw);
        SetBusy(true);
        try
        {
            // k-anonymity: only the first 5 hex chars of the hash are sent.
            var body = await Task.Run(() =>
            {
                using (var c = new WebClient())
                {
                    c.Headers.Add("Add-Padding", "true");
                    c.Headers.Add("User-Agent", "FreeGuard");
                    return c.DownloadString("https://api.pwnedpasswords.com/range/" + h.Substring(0, 5));
                }
            });
            int n = Core.PwnedCount(body, h.Substring(5));
            Print(n > 0
                ? "! BreachGuard: this password appeared in " + n.ToString("N0") + " data breaches. Change it everywhere you use it."
                : "BreachGuard: not found in any known breach.");
        }
        catch (Exception ex) { Print("x BreachGuard: " + ex.Message); }
        finally { SetBusy(false); }
    }

    async Task Clam()
    {
        string dir;
        var downloads = DownloadsDir();
        using (var d = new WinForms.FolderBrowserDialog { Description = "Folder for ClamAV to scan", SelectedPath = downloads })
        {
            if (d.ShowDialog() != WinForms.DialogResult.OK) return;
            dir = d.SelectedPath;
        }
        if (!System.IO.File.Exists(ClamExe) && !Ask("ClamAV (free, open-source antivirus by Cisco) isn't installed yet.\n\n" +
            "Install it now with winget? This accepts ClamAV's GPL-2.0 license. The first signature download is about 300 MB.")) return;
        Print("--- ClamAV scan ---");
        var hits = new List<string>();
        foreach (var l in await Run(ClamPs, false, dir))
            if (l.TrimStart().StartsWith("@HIT|")) hits.Add(l.Trim().Substring(5));
        if (hits.Count > 0 && Ask(hits.Count + " file(s) flagged by ClamAV. Move them to quarantine?\n\n" +
            "They'll be locked away where they can't run. False positive? Restore it from Exceptions."))
            await Run(QuarPs, false, (object)hits.ToArray(), quarDir);
    }

    async Task VirusTotal()
    {
        var d = new Microsoft.Win32.OpenFileDialog { Title = "File to check on VirusTotal" };
        if (d.ShowDialog(w) != true) return;
        var key = VtKey();
        if (key == null) return;
        Print("--- VirusTotal (only the file's fingerprint is sent, not the file) ---");
        var lines = await Run(VtPs, false, key, d.FileName);
        if (lines.Exists(l => l.Trim() == "@BADKEY"))
        {
            System.IO.File.Delete(VtKeyFile);
            Print("x VirusTotal rejected the API key. It was removed; you'll be asked for it again.");
        }
        else if (lines.Exists(l => l.Trim() == "@NOTFOUND") &&
                 Ask("VirusTotal has never seen this file. Upload it on virustotal.com for a full scan?\n\n" +
                     "Uploaded files are shared with security companies, so never upload private documents."))
            Open("https://www.virustotal.com/gui/home/upload");
    }

    // Free VirusTotal API key, stored encrypted for this Windows user (DPAPI).
    static string StoredVtKey()
    {
        try
        {
            if (System.IO.File.Exists(VtKeyFile))
                return Encoding.UTF8.GetString(ProtectedData.Unprotect(System.IO.File.ReadAllBytes(VtKeyFile), null, DataProtectionScope.CurrentUser));
        }
        catch { }
        return null;
    }

    string VtKey()
    {
        var stored = StoredVtKey();
        if (stored != null) return stored;
        if (Ask("VirusTotal checks files against 70+ antivirus engines. It needs a free API key:\n\n" +
                "1. Create a free account at virustotal.com\n2. Click your profile > API key, and copy it\n\nOpen the sign-up page now?"))
            Open("https://www.virustotal.com/gui/join-us");
        var key = Microsoft.VisualBasic.Interaction.InputBox("Paste your free VirusTotal API key:", "FreeGuard").Trim();
        if (key.Length == 0) return null;
        if (!System.Text.RegularExpressions.Regex.IsMatch(key, "^[0-9a-fA-F]{64}$")) { Print("x That doesn't look like a VirusTotal API key (64 letters and digits)."); return null; }
        System.IO.Directory.CreateDirectory(System.IO.Path.GetDirectoryName(VtKeyFile));
        System.IO.File.WriteAllBytes(VtKeyFile, ProtectedData.Protect(Encoding.UTF8.GetBytes(key), null, DataProtectionScope.CurrentUser));
        return key;
    }

    async Task Exceptions()
    {
        var ex = Program.Load<Window>("Exceptions.xaml");
        ex.Owner = w;
        Program.DarkTitle(ex);
        var exList = (ListBox)ex.FindName("ExList");
        var thList = (ListBox)ex.FindName("ThreatList");

        Func<Task> reload = async () =>
        {
            exList.Items.Clear();
            thList.Items.Clear();
            foreach (var line in await Run(ListExPs, true, quarDir))
            {
                var p = line.Trim().Split(new[] { '|' }, 3);
                if (p.Length < 2) continue;
                string label;
                switch (p[0])
                {
                    case "P": label = "Path:  "; break;
                    case "X": label = "Process:  "; break;
                    case "E": label = "Extension:  "; break;
                    case "A": label = "Allowed threat ID:  "; break;
                    case "H": label = "Trusted file (SHA-256):  "; break;
                    case "T":
                        var name = p.Length > 2 ? p[2] : p[1];
                        thList.Items.Add(new ListBoxItem { Content = "Defender:  " + name, Tag = new[] { "T", p[1], name } });
                        continue;
                    case "Q":
                        if (p.Length < 3) continue;
                        thList.Items.Add(new ListBoxItem { Content = "ClamAV quarantine:  " + p[2], Tag = new[] { "Q", p[1], p[2] } });
                        continue;
                    default: continue;
                }
                exList.Items.Add(new ListBoxItem { Content = label + p[1], Tag = new[] { p[0], p[1] } });
            }
            if (thList.Items.Count == 0) thList.Items.Add(new ListBoxItem { Content = "No threats detected.", IsEnabled = false });
        };

        Func<string, Task> add = async path =>
        {
            if (!Ask("Stop scanning this?\n\n" + path + "\n\nOnly do this if you fully trust everything in it.")) return;
            await Run(AddExPs, false, path);
            await reload();
        };

        ((Button)ex.FindName("BtnAddFolder")).Click += async (s, e) =>
        {
            using (var d = new WinForms.FolderBrowserDialog { Description = "Folder to exclude from scanning" })
                if (d.ShowDialog() == WinForms.DialogResult.OK) await add(d.SelectedPath);
        };
        ((Button)ex.FindName("BtnAddFile")).Click += async (s, e) =>
        {
            var d = new Microsoft.Win32.OpenFileDialog { Title = "File to exclude from scanning" };
            if (d.ShowDialog(ex) == true) await add(d.FileName);
        };
        ((Button)ex.FindName("BtnRemove")).Click += async (s, e) =>
        {
            var item = exList.SelectedItem as ListBoxItem;
            if (item == null) return;
            var t = (string[])item.Tag;
            await Run(RemoveExPs, false, t[0], t[1], dataDir);
            await reload();
        };
        ((Button)ex.FindName("BtnAllow")).Click += async (s, e) =>
        {
            var item = thList.SelectedItem as ListBoxItem;
            if (item == null || item.Tag == null) return;
            var t = (string[])item.Tag;
            if (!Ask("Allow and restore \"" + t[2] + "\"?\n\n" +
                     (t[0] == "T" ? "Defender will stop blocking it on this PC and restore quarantined copies. " : "The file goes back to where it was. ") +
                     "Only do this if you're sure it's a false positive or a tool you trust.")) return;
            await Run(t[0] == "T" ? AllowPs : RestorePs, false, t[1], t[2]);
            await reload();
        };

        ex.Show();
        await reload();
    }
}
