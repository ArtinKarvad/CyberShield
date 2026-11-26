"""Windows Microsoft Defender integration for CyberShield."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path


class DefenderUnavailable(RuntimeError):
    pass


class DefenderService:
    """Use the installed Windows Defender engine; never emulate signatures."""

    def __init__(self):
        self.powershell = shutil.which("powershell.exe") or shutil.which("pwsh.exe")

    @staticmethod
    def _no_window_flag():
        return getattr(subprocess, "CREATE_NO_WINDOW", 0)

    def _run_powershell(self, script: str, timeout: int = 20):
        if os.name != "nt" or not self.powershell:
            raise DefenderUnavailable("Microsoft Defender PowerShell tools are available only on Windows.")
        result = subprocess.run(
            [self.powershell, "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            creationflags=self._no_window_flag(),
        )
        if result.returncode != 0:
            detail = (result.stderr or result.stdout or "PowerShell command failed.").strip()
            raise DefenderUnavailable(detail[-2000:])
        return result.stdout.strip()

    def status(self) -> dict:
        script = (
            "$ErrorActionPreference='Stop'; "
            "Get-MpComputerStatus | Select-Object AMServiceEnabled,AMRunningMode,AntivirusEnabled,"
            "RealTimeProtectionEnabled,BehaviorMonitorEnabled,IoavProtectionEnabled,"
            "AntivirusSignatureVersion,AntivirusSignatureLastUpdated,QuickScanEndTime,FullScanEndTime "
            "| ConvertTo-Json -Compress"
        )
        output = self._run_powershell(script)
        if not output:
            raise DefenderUnavailable("Microsoft Defender returned no protection status.")
        data = json.loads(output)
        data["engine"] = "Microsoft Defender Antivirus"
        data["available"] = True
        data["realtime_protected"] = bool(data.get("AMServiceEnabled") and data.get("AntivirusEnabled") and data.get("RealTimeProtectionEnabled"))
        return data

    def update_signatures(self) -> dict:
        script = (
            "$ErrorActionPreference='Stop'; Update-MpSignature; "
            "Get-MpComputerStatus | Select-Object AntivirusSignatureVersion,AntivirusSignatureLastUpdated "
            "| ConvertTo-Json -Compress"
        )
        output = self._run_powershell(script, timeout=300)
        return {"updated": True, "status": json.loads(output) if output else {}}

    @staticmethod
    def _mpcmdrun_path() -> Path:
        candidates = []
        program_data = Path(os.environ.get("ProgramData", r"C:\ProgramData"))
        platform_root = program_data / "Microsoft" / "Windows Defender" / "Platform"
        if platform_root.is_dir():
            version_dirs = [p for p in platform_root.iterdir() if p.is_dir()]
            def version_key(path):
                return tuple(int(n) if n.isdigit() else -1 for n in re.split(r"[.\-_]", path.name))
            candidates.extend(p / "MpCmdRun.exe" for p in sorted(version_dirs, key=version_key, reverse=True))
        program_files = Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
        candidates.append(program_files / "Windows Defender" / "MpCmdRun.exe")
        for candidate in candidates:
            if candidate.is_file():
                return candidate
        raise DefenderUnavailable("MpCmdRun.exe was not found. Microsoft Defender may be disabled or unavailable.")

    @staticmethod
    def _resource_strings(value):
        if isinstance(value, str):
            return [value]
        if isinstance(value, list):
            return [item for child in value for item in DefenderService._resource_strings(child)]
        if isinstance(value, dict):
            return [item for child in value.values() for item in DefenderService._resource_strings(child)]
        return []

    @staticmethod
    def _resource_path(value):
        raw = str(value).strip().strip("\"'")
        if raw.lower().startswith("file:_"):
            return raw[6:]
        if raw.lower().startswith("file:"):
            return raw[5:].lstrip("_")
        return ""

    @staticmethod
    def _within_scope(resource_path: str, scan_path: Path) -> bool:
        if not resource_path or not Path(resource_path).exists():
            return False
        try:
            resource = os.path.normcase(os.path.abspath(resource_path))
            scope = os.path.normcase(os.path.abspath(scan_path))
            if os.path.isfile(scope):
                return resource == scope
            return os.path.commonpath((resource, scope)) == scope
        except (OSError, ValueError):
            return False

    @staticmethod
    def _paths_from_scan_output(output: str):
        """Extract only explicit file resource paths from this scan's output."""
        paths = set()
        # MpCmdRun's resource records commonly use file:_C:\\... . Keep this
        # deliberately narrow: guessing a path from unrelated localized text
        # could offer a clean file for quarantine.
        resource_pattern = re.compile(
            r"(?i)\bfile:_?((?:[a-z]:\\|\\\\)[^,;\r\n\"<>]+)"
        )
        labeled_path_pattern = re.compile(
            r"(?i)\b(?:resource|file(?:\s+path)?|path)\s*[:=]\s*\"?((?:[a-z]:\\|\\\\)[^,;\r\n\"<>]+)"
        )
        for line in output.splitlines():
            matches = list(resource_pattern.finditer(line))
            matches.extend(labeled_path_pattern.finditer(line))
            for match in matches:
                candidate = match.group(1).strip().rstrip(" \t'")
                if candidate:
                    paths.add(candidate)
        return sorted(paths, key=str.casefold)

    def scan_path(self, path: str, remediate: bool = False, timeout: int = 21600) -> dict:
        if os.name != "nt":
            raise DefenderUnavailable("Microsoft Defender scanning requires Windows.")
        scan_path = Path(path).expanduser().resolve()
        if not scan_path.exists():
            raise FileNotFoundError(f"Scan target does not exist: {scan_path}")
        executable = self._mpcmdrun_path()
        args = [str(executable), "-Scan", "-ScanType", "3", "-File", str(scan_path)]
        if not remediate:
            args.append("-DisableRemediation")
        result = subprocess.run(
            args,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            creationflags=self._no_window_flag(),
        )
        # MpCmdRun uses 0 for no malware/remediated and 2 for detections or scan errors.
        if result.returncode not in (0, 2):
            detail = (result.stderr or result.stdout or f"MpCmdRun exited with code {result.returncode}.").strip()
            raise DefenderUnavailable(detail[-2000:])
        combined_output = "\n".join(part for part in (result.stdout, result.stderr) if part)
        detections = []
        for path in self._paths_from_scan_output(combined_output):
            if self._within_scope(path, scan_path):
                detections.append({
                    "file_path": path,
                    "threat_level": "malicious",
                    "threats": ["Microsoft Defender reported a detection in this scan"],
                    "engine": "Microsoft Defender Antivirus",
                    "action_success": False,
                    "sha256": "",
                })
        output_lines = [line.strip() for line in combined_output.splitlines() if line.strip()]
        # Exit code 2 also covers scan errors. Without an explicit resource path,
        # never turn it into a clean result or a quarantine action.
        details_available = result.returncode != 2 or bool(detections)
        return {
            "path": str(scan_path),
            "engine": "Microsoft Defender Antivirus",
            "remediation_requested": remediate,
            "scan_exit_code": result.returncode,
            "results": detections,
            "detection_details_available": details_available,
            "engine_output": output_lines[-30:] if not details_available else [],
        }
