# ws.ps1 - read-only Windows quick survey

One command prints a report on a Windows machine: system, firewall, antivirus, updates, logs and audit, remote-access tools and sessions, programs that start by themselves, running programs with their signatures, network connections, shares, signs of USB-spreading malware and DLL side-loading, traces of file-renaming worms (originals hidden as `v<name>`, empty `v*.ico` markers), and signs of personal use of the machine: games, Android emulators, video tools, cracks and activators, VPNs, crypto, proxyware, torrent clients (installed, folders, shortcuts, running, run history), Chrome Remote Desktop accounts of the last 30 days (masked), and the hours of the day the machine is used.

Run in PowerShell opened with "Run as Administrator":

```powershell
[Net.ServicePointManager]::SecurityProtocol=3072; irm tdanh2711.github.io/ws | iex
```

Windows 7 / PowerShell 2.0:

```powershell
[Net.ServicePointManager]::SecurityProtocol=3072; iex (New-Object Net.WebClient).DownloadString('https://tdanh2711.github.io/ws/')
```

If the download fails on Windows 7 (no TLS 1.2 support in its .NET), open `https://tdanh2711.github.io/ws/ws.ps1` in a browser, save it, and run `powershell -ExecutionPolicy Bypass -File ws.ps1`.

- It only reads. It changes no setting, service, file or registry value.
- It saves one copy of the report in `%TEMP%` (the path is printed at the end). Set `$WsNoSave=1` first to skip that.
- Checking signatures opens files; an antivirus with real-time protection scans them and may quarantine what it detects. To skip signature checks (no program file is opened), set `$WsNoSig=1` first: `$WsNoSig=1; irm tdanh2711.github.io/ws | iex`.
- It does not read browser history, documents or mail.
- A warning (`[!]`) is a lead to check, not proof of infection.

`index.html` and `ws.ps1` are the same file; `index.html` lets the short address work.
