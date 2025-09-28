import logging
import subprocess
import json
import shutil
from pathlib import Path
from typing import Optional

# 1. ADD THIS IMPORT
from agent.adapters.siem_client import send_to_siem

log = logging.getLogger("dalfox")

class DalfoxRunner:
    def __init__(self):
        self.dalfox_available = self._check_dalfox_availability()
    
    def _check_dalfox_availability(self) -> bool:
        """Check if Dalfox is installed and available."""
        return shutil.which("dalfox") is not None

    # 2. ADD THIS NEW PRIVATE METHOD
    def _parse_and_send_report(self, report_path: str, target: str):
        """Parses the Dalfox JSON report and sends findings to the SIEM."""
        try:
            report_file = Path(report_path)
            if not report_file.exists():
                return

            results = json.loads(report_file.read_text())
            if not isinstance(results, list):
                return

            log.info(f"Found {len(results)} potential vulnerabilities in Dalfox report. Sending to SIEM.")
            for poc in results:
                if poc.get("is_vulnerable"):
                    finding = {
                        "tool": "Dalfox",
                        "type": "XSS Vulnerability",
                        "target": target,
                        "vulnerable_url": poc.get("url"),
                        "parameter": poc.get("param"),
                        "payload": poc.get("poc"),
                        "evidence": {
                            "method": poc.get("method"),
                            "data": poc.get("data"),
                        }
                    }
                    send_to_siem(finding)
        except Exception as e:
            log.error(f"Failed to parse Dalfox report and send to SIEM: {e}")
    
    def scan(self, target: str, is_file: bool = False) -> Optional[str]:
        """
        Runs Dalfox to scan for XSS vulnerabilities and sends findings to SIEM.
        'target' can be a single URL or a path to a file containing multiple URLs.
        Returns the path to the JSON report file.
        """
        if not self.dalfox_available:
            log.warning("Dalfox is not installed. Skipping XSS scan. Install with: go install github.com/hahwul/dalfox/v2@latest")
            return None

        report_path = "logs/dalfox_report.json"
        log.info(f"Running Dalfox XSS scan on: {target}")
        
        try:
            command = ["dalfox", "file" if is_file else "url", target, "--format", "json", "-o", report_path]
            result = subprocess.run(command, capture_output=True, text=True, check=False, timeout=600, encoding='utf-8', errors='ignore')

            # Handle cases where Dalfox finds nothing and prints non-JSON output
            if result.returncode != 0 and "No PoC Found" not in result.stderr and "target is not vulnerable" not in result.stdout:
                 log.error(f"Dalfox encountered an error: {result.stderr or result.stdout}")
                 return None

            log.info(f"Dalfox scan complete. Report saved to {report_path}")

            # 3. ADD THIS CALL
            self._parse_and_send_report(report_path, target)

            return report_path
        except Exception as e:
            log.error(f"Dalfox scan failed: {e}")
            return None
