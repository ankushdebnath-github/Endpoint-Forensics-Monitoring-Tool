# Endpoint Forensics & Monitoring Tool

A Windows desktop tool that watches one PC for signs of an attack, writes everything to a log and turns that log into a PDF report.

It only reads. It never stops a program, deletes a file, changes a setting or sends anything over the internet.

## What it checks

| Check | How often | Examples | MITRE ATT&CK |
|---|---|---|---|
| Known attack tools | 1.5 s | Mimikatz, Netcat, Nmap, Hydra, Rubeus, also when run through Python | T1003, T1046, T1059, T1110 |
| Who started what | 1.5 s | Word opens PowerShell, a web server opens cmd | T1204.002, T1505.003 |
| Risky commands | 1.5 s | Deleting backups, encoded PowerShell, certutil downloads, clearing the event log | T1490, T1027, T1105, T1070.001 |
| Fake Windows programs | 1.5 s | `svchost.exe` running from a Downloads folder | T1036.005 |
| Tunnel tools | 1.5 s | Chisel, Ligolo, socat, plink | T1572 |
| Network | 5 s | Connections to ports such as 4444, open proxy ports | T1571, T1090 |
| Start-up settings | 10 s | New Run entries, changed Winlogon or LSA values | T1547 |
| Failed logins | 20 s | 5 or more in 10 minutes (needs administrator rights) | T1110 |
| Important files | 30 s | hosts file, `cmd.exe`, lock screen programs replaced by `cmd.exe` | T1565.001, T1546.008 |

## Start

Needs Windows 10 or 11 and Python 3.10 or newer.

```powershell
py -m pip install -r requirements.txt
```

```powershell
py main_app_v2.py
```

To check failed logins as well, open PowerShell with **Run as administrator** first.

Without a window:

```powershell
py monitor_engine.py
```

Only the PDF report of the last 24 hours:

```powershell
py report_generator.py
```

## The window

- **Alerts**: warnings and critical alerts. Click a line to see the program, who started it, the path and the command.
- **All activity**: every program that started, with a search box.
- **Running programs**: everything running now, most memory first.
- **Trust this program**: stops alerts for a program you know. It is still logged.
- **Generate PDF report**: summary, alerts, latest programs, and the SHA256 of the log.

## Where the data is

In the folder `.endpoint-forensics` in your user folder: `forensic_data.json`, `forensic_data.csv`, `allowlist.txt` and `reports`. A log file starts again at 20 MB and the one before it is kept.

The log holds user names, program names and paths. Commands are only saved for alerts, and passwords in them are hidden where they can be recognised. Do not share the log without reading it.

## Limits

- It looks at the PC every 1.5 seconds. A program that opens and closes faster than that can be missed.
- Tools are recognised by name. A renamed tool is only noticed when it does something from the other checks.
- An alert is a reason to look, not proof. No alerts does not prove that the PC is clean.
- Changes made before the tool was started are not seen, except a replaced lock screen program.
- It does not replace an antivirus or an EDR product.

## Files

| File | Job |
|---|---|
| `main_app_v2.py` | Starts the window |
| `ui_dashboard.py` | The window |
| `monitor_engine.py` | Runs all checks and writes the log |
| `threat_detector.py` | Attack tools and ports |
| `advanced_detector.py` | Behaviour, risky commands, failed logins |
| `pivot_detector.py` | Tunnels and proxies |
| `forensic_memory_tools.py` | Program details, start-up settings, important files |
| `report_generator.py` | The PDF report |
