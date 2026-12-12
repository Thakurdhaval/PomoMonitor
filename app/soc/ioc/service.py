"""
Threat Intelligence & IOC Management Service
Cryptographic file hashing (SHA256, MD5, SHA1), local IOC matching, and MITRE mapping.
Never uploads files or telemetry to external third parties without explicit user consent.
"""

import hashlib
import os
from pathlib import Path
from datetime import datetime
from typing import Dict, Any, Optional, List


class ThreatIntelService:
    """Calculates cryptographic hashes and manages threat intelligence IOCs."""

    @staticmethod
    def calculate_file_hashes(file_path: Path) -> Dict[str, str]:
        """Calculates SHA256, SHA1, and MD5 for any local file safely in 64KB chunks."""
        if not file_path.exists() or not file_path.is_file():
            raise FileNotFoundError(f"File not found: {file_path}")

        h_sha256 = hashlib.sha256()
        h_sha1 = hashlib.sha1()
        h_md5 = hashlib.md5()

        with open(file_path, "rb") as f:
            while chunk := f.read(65536):
                h_sha256.update(chunk)
                h_sha1.update(chunk)
                h_md5.update(chunk)

        stat = file_path.stat()
        return {
            "file_name": file_path.name,
            "file_size_bytes": stat.st_size,
            "sha256": h_sha256.hexdigest(),
            "sha1": h_sha1.hexdigest(),
            "md5": h_md5.hexdigest(),
            "modified_time": datetime.fromtimestamp(stat.st_mtime).isoformat(),
        }

    @staticmethod
    def check_ioc_match(ioc_value: str, soc_db) -> Optional[Dict[str, Any]]:
        """Matches a hash, IP, or domain against the local threat intelligence catalog."""
        if not soc_db:
            return None
        return soc_db.search_ioc(ioc_value.strip().lower())
