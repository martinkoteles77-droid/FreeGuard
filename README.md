# FreeGuard

A free, open-source, privacy-first security app for Windows 11. No account, no subscription, no ads, no telemetry.

FreeGuard doesn't reinvent a virus engine. It puts a simple, dark, minimal interface on top of **Microsoft Defender**
(the antivirus already built into Windows), makes it stricter, and adds second opinions from **ClamAV** and
**VirusTotal** when you want them.

![FreeGuard main window](docs/screenshot.png)

## Features

| | |
|---|---|
| **Virus scan** | Quick, full and offline (rootkit) scans with Microsoft Defender. Stop button. Threats are quarantined. |
| **Second opinion** | Scan a folder with ClamAV, or check a file against 70+ engines on VirusTotal (fingerprint only). |
| **Background protection** | Runs quietly in the tray. Plays a chime and shows a window with the file, its location, type, threat, publisher and every engine's verdict when something dangerous appears. |
| **Max protection** | Ransomware shield, 17 Microsoft attack-surface rules (trojans, RATs, macro/script/USB malware, password theft), network protection, quarantine for anything suspicious, firewall and SmartScreen on, SMBv1 and AutoRun off, LSA protection. One click to turn the strict parts off again. |
| **Exceptions** | Exclude trusted files/folders, allow a false positive and restore it from quarantine. |
| **Cleanup** | Removes old temp files, update cache and crash dumps. |
| **Driver updater** | Microsoft-signed drivers from Windows Update only. |
| **Anti-track** | Turns off the advertising ID, tailored ads, activity history and extra diagnostics. |
| **BreachGuard** | Checks if a password appeared in a data breach (Have I Been Pwned, k-anonymity). |
| **VPN** | Opens Windows' built-in VPN client, or points to a free no-logs VPN. |
| **Tamper resistance** | Runs with admin rights from an admin-only folder, a 5-minute watchdog restarts it, alarms if Defender is switched off. |
| **Light** | ~0% CPU when idle, below-normal priority, Defender's background scans capped at 20% CPU and only when you're idle. |

Honest limits: no antivirus catches everything. Malware that already has admin or kernel rights can stop any app,
FreeGuard included.

## Privacy

FreeGuard collects nothing and has no server. It never uploads your files. Everything below is **off until you use it**,
except Microsoft Defender's own cloud protection, which is part of Windows.

| What | When | What leaves your PC | To whom |
|---|---|---|---|
| BreachGuard | You click Check | First 5 characters of the password's SHA-1 hash ([k-anonymity](https://haveibeenpwned.com/API/v3#PwnedPasswords)) | Have I Been Pwned |
| VirusTotal (manual) | You pick a file | The file's SHA-256 fingerprint, your API key | VirusTotal (Google) |
| VirusTotal (new downloads) | Only if you turn it on in the tray menu | SHA-256 fingerprints of new programs/scripts/archives in Downloads and Desktop | VirusTotal (Google) |
| ClamAV | First ClamAV scan | Installs/updates ClamAV with winget, downloads virus signatures | Microsoft winget, Cisco ClamAV mirrors |
| Driver updater | You click it | Normal Windows Update request | Microsoft |
| Defender cloud protection | Always (Windows default) | File fingerprints and metadata of suspicious files | Microsoft |
| Defender sample upload | Max protection sets this to **ask you first** every time | The suspicious file, only if you agree | Microsoft |

Stored on your PC only:
- VirusTotal API key: encrypted with Windows DPAPI for your user (`%LOCALAPPDATA%\FreeGuard`).
- Quarantine, trusted-file fingerprints, startup setting: `Data\` next to `FreeGuard.exe`, readable by admins only.
- The activity log is kept in memory and is gone when FreeGuard closes.

## Install (portable, no installer)

1. Build it (below) or download a release, and you get a `FreeGuard` folder.
2. Move the folder to `C:\Program Files\FreeGuard`. This matters: FreeGuard runs with admin rights, and an
   admin-only folder stops malware from swapping the program.
3. Run `FreeGuard.exe` and accept the admin prompt.
4. Optional: right-click the tray icon, then **Start with Windows**.

To remove it: untick **Start with Windows**, choose **Exit**, then delete the folder.

## Build from source

Needs only Windows 10/11. It uses the C# compiler that ships with Windows, with no SDK and no downloads:

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

Output: `dist\FreeGuard\` (FreeGuard.exe, README, LICENSE).

Health check (read-only, run as admin for full coverage):

```powershell
powershell -ExecutionPolicy Bypass -File .\verify.ps1
```

## Layout

```
src/FreeGuard.cs     app logic (UI, background monitor, all PowerShell actions)
src/*.xaml           windows and theme
src/app.manifest     requests admin rights
build.ps1            builds dist\FreeGuard
verify.ps1           read-only health check of every feature
```

## License

MIT. See [LICENSE](LICENSE). Microsoft Defender, ClamAV and VirusTotal are separate products with their own terms.
