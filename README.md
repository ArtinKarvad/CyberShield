Here’s the English version, ready to paste into your `README.md`:

```markdown
# CyberShield

A Windows desktop security console for running Microsoft Defender scans, reviewing findings, and moving files to encrypted quarantine with user approval. It also provides heuristic network monitoring.

> **Project status:** Experimental  
> CyberShield is not a standalone antivirus and does not replace Microsoft Defender or Windows Security.

## Features

- PyQt6 desktop interface with Persian and English support
- Light and dark themes
- Microsoft Defender status display and security intelligence update requests
- Custom scans of individual files or folders using Microsoft Defender
- Scans of common user folders, such as temporary, startup, and downloads folders
- Custom scans of the Windows drive
- Review of scan findings and user confirmation before quarantine
- Local quarantine protected with Windows DPAPI and SHA-256 verification on restore
- Network monitoring with heuristic alerts for behaviors such as port scanning and unusual packet volume

## Scanning and quarantine

Microsoft Defender scans the files. For CyberShield custom scans, the app requests that Defender take no automatic remediation action, then displays the results for review. If the scan output is ambiguous, CyberShield should mark the result as requiring review.

After the user confirms, the file is encrypted in the current Windows user's local quarantine and removed from its original location. CyberShield checks the file's SHA-256 hash before restoring it. Files larger than 256 MiB are not supported by CyberShield's quarantine feature.

**Note:** Windows real-time protection operates independently of CyberShield and follows the settings in Windows Security. Defender may detect or quarantine a file before a CyberShield scan runs.

## Network monitoring

Network monitoring uses Scapy and records alerts based on behavioral rules. It is intended for monitoring and alerting; it does not block traffic and is not a replacement for a firewall or an enterprise intrusion detection system. On Windows, packet capture may require Npcap and suitable permissions.

## Requirements

- Windows 10 or later
- Python 3.10 or later
- Microsoft Defender Antivirus for antivirus scans
- Python packages: Flask, PyQt6, and Scapy
- Npcap for packet monitoring on Windows

## Setup

In PowerShell, from the project root:

```powershell
py -m pip install Flask PyQt6 scapy
```

Start the backend:

```powershell
py -m backend.app
```

Then, in a second PowerShell window, start the desktop interface:

```powershell
py frontend\main.py
```

The local backend listens on `127.0.0.1:5000`.

> Some Microsoft Defender operations may require administrator privileges. The local API does not currently require authentication; do not expose it to a network or run it as Administrator.

## API

| Route | Purpose |
|---|---|
| `GET /api/health` | Check backend status |
| `GET /api/protection/status` | Get Microsoft Defender status |
| `POST /api/protection/update` | Request a security intelligence update |
| `POST /api/protection/scan` | Scan a custom target, common folders, or the Windows drive |
| `GET /api/protection/quarantine` | List quarantined files |
| `POST /api/protection/quarantine` | Quarantine a file after explicit confirmation |
| `POST /api/protection/quarantine/<id>/restore` | Restore a file after explicit confirmation |
| `GET /api/network/stats` | Get network monitoring statistics |
| `POST /api/network/start` | Start network monitoring |
| `POST /api/network/stop` | Stop network monitoring |

## Safe testing

Use the harmless EICAR test file to check antivirus response. Do not use real malware for testing. Microsoft Defender may detect the file with its own real-time protection, so the file disappearing does not necessarily mean the CyberShield scan ran successfully.

- [Download the EICAR test file](https://www.eicar.org/download-anti-malware-testfile/)
- [Microsoft guide to testing with EICAR](https://learn.microsoft.com/en-us/defender-endpoint/validate-antimalware)
- [MpCmdRun scan options](https://learn.microsoft.com/en-us/defender-endpoint/command-line-arguments-microsoft-defender-antivirus)

## Limitations

- File detection depends on the Microsoft Defender engine and its security intelligence.
- CyberShield does not include its own signature engine, file system filter driver, or independent real-time protection.
- Network alerts use behavioral rules and cannot guarantee detection of every attack.
- Defender scan exit codes can indicate either a threat requiring action or a scan error; ambiguous results should be reviewed in Windows Security.
- This experimental project is not intended for enterprise protection or as a replacement for a certified antivirus product.

## License

No project license has been selected yet. Add a `LICENSE` file before publishing or accepting contributions.
```
