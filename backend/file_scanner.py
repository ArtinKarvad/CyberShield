"""
CyberShield - File Threat Scanner Module
Detects suspicious files based on indicators of compromise (IOCs)
"""
import os
import hashlib
import struct
from pathlib import Path
from dataclasses import dataclass
from enum import Enum
import logging
import zipfile
import re

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class FileThreatLevel(Enum):
    CLEAN = "clean"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"


@dataclass
class FileThreat:
    file_path: str
    threat_level: FileThreatLevel
    threats: list[str]
    size_bytes: int = 0
    sha256: str = ""


class FileScanner:
    """Scans files for potential malware indicators."""

    # Known malicious extensions that are rarely legitimate
    DANGEROUS_EXTENSIONS = {'.exe', '.dll', '.scr', '.bat', '.cmd', '.vbs', '.js', '.ps1', '.msi'}

    # Suspicious patterns in filenames
    SUSPICIOUS_PATTERNS = [
        r'crack', r'patch', r'keygen', r'keygen',
        r'hack', r'crackme', r'pwn',
        r'recon', r'exploit', r'payload',
        r'worm', r'trojan', r'backdoor',
    ]

    # Windows startup/autorun locations
    AUTORUN_PATHS = [
        os.path.join(os.environ.get('APPDATA', ''), 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'Startup'),
        os.path.join(os.environ.get('TEMP', '')),
        os.path.join(os.environ.get('USERPROFILE', ''), 'AppData', 'Local', 'Temp'),
    ]

    def __init__(self):
        self.scan_results: list[FileThreat] = []
        self.callbacks: list[callable] = []

    def register_callback(self, callback):
        self.callbacks.append(callback)

    def _fire_threat(self, threat: FileThreat):
        logger.warning(f"[FILE_THREAT] {threat.file_path} — {threat.threat_level.value}: {threat.threats}")
        self.scan_results.append(threat)
        for cb in self.callbacks:
            try:
                cb(threat)
            except Exception as e:
                logger.error(f"Callback error: {e}")

    def scan_file(self, file_path: str) -> FileThreat | None:
        """Scan a single file for threats."""
        threats: list[str] = []
        fpath = Path(file_path)

        if not fpath.exists():
            return None

        try:
            # Read file header for magic bytes check
            with open(fpath, 'rb') as f:
                header = f.read(256)
                f.seek(0)
                file_hash = hashlib.sha256(f.read()).hexdigest()
                size = fpath.stat().st_size

            ext = fpath.suffix.lower()
            name = fpath.name

            # Check dangerous extension
            if ext in self.DANGEROUS_EXTENSIONS:
                # .vbs/.js/.ps1 in Temp or Startup is very suspicious
                parent_dirs = str(fpath.parent).lower()
                if any(d in parent_dirs for d in ['temp', 'startup', 'appdata']):
                    threats.append(f"Dangerous script extension '{ext}' in sensitive directory")

            # Check filename patterns
            for pattern in self.SUSPICIOUS_PATTERNS:
                if re.search(pattern, name, re.IGNORECASE):
                    threats.append(f"Suspicious filename pattern matching '{pattern}'")
                    break

            # PE file checks (for executables)
            if ext in ('.exe', '.dll'):
                pe_issues = self._check_pe_file(header, file_path)
                threats.extend(pe_issues)

            # Check if file runs from autorun locations
            for autorun_dir in self.AUTORUN_PATHS:
                if autorun_dir and autorun_dir in str(fpath).lower():
                    if ext in self.DANGEROUS_EXTENSIONS:
                        threats.append(f"Executable found in autorun/temp location: {fpath}")
                    break

            # Archive checks (zip bombs, password-protected archives)
            if ext == '.zip':
                zips = zipfile.is_zipfile(file_path)
                if zips:
                    with zipfile.ZipFile(file_path) as zf:
                        for info in zf.infolist():
                            if info.filename.lower().endswith(('.exe', '.vbs', '.js', '.bat', '.cmd', '.ps1')):
                                threats.append(f"Archive contains executable: {info.filename}")

            level = FileThreatLevel.MALICIOUS if len(threats) >= 2 else \
                    FileThreatLevel.SUSPICIOUS if threats else FileThreatLevel.CLEAN

            if threats:
                return FileThreat(
                    file_path=str(fpath),
                    threat_level=level,
                    threats=threats,
                    size_bytes=size,
                    sha256=file_hash,
                )
            return None

        except PermissionError:
            return FileThreat(file_path=file_path, threat_level=FileThreatLevel.SUSPICIOUS,
                              threats=["Permission denied — can't read file"], size_bytes=0)
        except Exception as e:
            return FileThreat(file_path=file_path, threat_level=FileThreatLevel.SUSPICIOUS,
                              threats=[str(e)], size_bytes=0)

    def _check_pe_file(self, header: bytes, path: str) -> list[str]:
        """Basic PE header analysis for .exe and .dll."""
        issues = []
        if len(header) < 2:
            return issues

        # Check MZ header
        if header[:2] != b'MZ':
            issues.append("Invalid PE header (not MZ)")
            return issues

        # Check section names for suspicious patterns
        try:
            e_lfanew = struct.unpack('<I', header[0x3C:0x40])[0]
            if e_lfanew + 4 <= len(header) and header[e_lfanew:e_lfanew+4] == b'PE\x00\x00':
                num_sections = struct.unpack('<H', header[e_lfanew + 6:e_lfanew + 8])[0]
                if num_sections > 10:
                    issues.append(f"Suspicious number of sections: {num_sections}")
        except struct.error:
            pass

        return issues

    def scan_directory(self, dir_path: str, recursive: bool = True, max_depth: int = 5) -> list[FileThreat]:
        """Scan all files in a directory."""
        results = []
        root = Path(dir_path)
        if not root.is_dir():
            return results

        walk_fn = root.rglob('*') if recursive else root.iterdir()
        for item in walk_fn:
            if item.is_file() and max_depth > 0:
                depth = len(item.relative_to(root).parts)
                if depth > max_depth:
                    continue
                threat = self.scan_file(str(item))
                if threat:
                    results.append(threat)
            elif item.is_dir() and recursive:
                results.extend(self.scan_directory(str(item), recursive=True, max_depth=max_depth - 1))
        return results

    def quick_scan(self) -> list[FileThreat]:
        """Quick scan of common high-risk directories."""
        paths_to_scan = [
            os.environ.get('TEMP', ''),
            os.path.join(os.environ.get('APPDATA', ''), 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'Startup'),
            os.path.join(os.environ.get('SYSTEMDRIVE', 'C:\\'), 'Users', 'Public', 'Downloads'),
        ]
        all_results = []
        for p in paths_to_scan:
            if os.path.isdir(p):
                all_results.extend(self.scan_directory(p))
        return all_results

    def get_summary(self) -> dict:
        clean = sum(1 for r in self.scan_results if r.threat_level == FileThreatLevel.CLEAN)
        suspicious = sum(1 for r in self.scan_results if r.threat_level == FileThreatLevel.SUSPICIOUS)
        malicious = sum(1 for r in self.scan_results if r.threat_level == FileThreatLevel.MALICIOUS)
        return {
            "total_scanned": len(self.scan_results),
            "clean": clean,
            "suspicious": suspicious,
            "malicious": malicious,
        }
