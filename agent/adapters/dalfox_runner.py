import logging
import subprocess
import json
import shutil
from pathlib import Path
from typing import Optional

log = logging.getLogger("dalfox")

class DalfoxRunner:
    def __init__(self):
        self.dalfox_available = self._check_dalfox_availability()
    
    def _check_dalfox_availability(self) -> bool:
        """Check if Dalfox is installed and available."""
        return shutil.which("dalfox") is not None
    
    def scan(self, target: str, is_file: bool = False) -> list[dict]:
        """
        Runs Dalfox to scan for XSS vulnerabilities.
        'target' can be a single URL or a path to a file containing multiple URLs.
        """
        if not self.dalfox_available:
            log.warning("Dalfox is not installed. Skipping XSS scan. Install with: go install github.com/hahwul/dalfox/v2@latest")
            return []

        log.info(f"Running Dalfox XSS scan on: {target}")
        output_file = Path("logs/dalfox_results.json")
        
        try:
            command = ["dalfox", "file" if is_file else "url", target, "--format", "json"]
            result = subprocess.run(command, capture_output=True, text=True, check=False, timeout=600, encoding='utf-8', errors='ignore')

            # Handle cases where Dalfox finds nothing and prints non-JSON output
            if result.returncode != 0 and "No PoC Found" not in result.stderr and "target is not vulnerable" not in result.stdout:
                 log.error(f"Dalfox encountered an error: {result.stderr or result.stdout}")
                 return []

            # Process valid JSON line output
            findings = []
            for line in result.stdout.strip().split('\n'):
                if line.startswith('{'):
                    try:
                        findings.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue # Ignore non-JSON lines
            
            log.info(f"Dalfox found {len(findings)} potential XSS vulnerabilities.")
            if findings:
                output_file.write_text(json.dumps(findings, indent=2))
            return findings
        except Exception as e:
            log.error(f"An unexpected error occurred with Dalfox: {e}")
            return []
