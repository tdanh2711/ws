# ws.ps1 - read-only Windows quick survey

One command prints a report on a Windows machine: system, firewall, antivirus, updates, logs and audit, remote-access tools and sessions, programs that start by themselves, running programs with their signatures, network connections, shares, and signs of USB-spreading malware and DLL side-loading.

Run in PowerShell opened with "Run as Administrator":

```powershell
[Net.ServicePointManager]::SecurityProtocol=3072; irm tdanh2711.github.io/ws | iex
```

Windows 7 / PowerShell 2.0:

```powershell
[Net.ServicePointManager]::SecurityProtocol=3072; iex (New-Object Net.WebClient).DownloadString('https://tdanh2711.github.io/ws/')
```

- It only reads. It changes no setting, service, file or registry value.
- It saves one copy of the report in `%TEMP%` (the path is printed at the end). Set `$WsNoSave=1` first to skip that.
- Checking signatures opens files; an antivirus with real-time protection scans them and may quarantine what it detects.
- A warning (`[!]`) is a lead to check, not proof of infection.

`index.html` and `ws.ps1` are the same file; `index.html` lets the short address work.
