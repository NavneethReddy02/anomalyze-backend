import logging
import subprocess
import json
import shutil
from pathlib import Path
from typing import List

# 1. ADD THIS IMPORT
from agent.adapters.siem_client import send_to_siem

log = logging.getLogger("arjun")

class ArjunRunner:
    def __init__(self):
        self.arjun_available = self._check_arjun_availability()
    
    def _check_arjun_availability(self) -> bool:
        """Check if Arjun is installed and available."""
        return shutil.which("arjun") is not None

    # 2. ADD THIS NEW PRIVATE METHOD
    def _parse_and_send_report(self, report_path: str, target_url: str):
        """Parses the Arjun JSON report and sends findings to the SIEM."""
        try:
            report_file = Path(report_path)
            if not report_file.exists():
                return

            results = json.loads(report_file.read_text())
            if not isinstance(results, dict):
                return

            log.info(f"Found {len(results)} URLs with parameters in Arjun report. Sending to SIEM.")
            for url, params in results.items():
                if params and len(params) > 0:
                    finding = {
                        "tool": "Arjun",
                        "type": "Parameter Discovery",
                        "target": target_url,
                        "discovered_url": url,
                        "parameters": params,
                        "parameter_count": len(params),
                        "evidence": {
                            "source": "Arjun Parameter Discovery",
                            "method": "GET/POST parameter enumeration"
                        }
                    }
                    send_to_siem(finding)
        except Exception as e:
            log.error(f"Failed to parse Arjun report and send to SIEM: {e}")
    
    def discover(self, target_url: str) -> List[str]:
        """Runs Arjun to discover hidden parameters and sends findings to SIEM."""
        if not self.arjun_available:
            log.warning("Arjun is not installed. Skipping parameter discovery. Install with: go install github.com/s0md3v/Arjun@latest")
            return [target_url]
            
        log.info(f"Running Arjun for parameter discovery on {target_url}")
        output_file = Path("logs/arjun_results.json")
        
        try:
            # Arjun will find parameters and output results as JSON
            command = ["arjun", "-u", target_url, "-oJ", str(output_file)]
            subprocess.run(command, capture_output=True, text=True, check=True, timeout=300, encoding='utf-8', errors='ignore')

            if output_file.exists():
                results = json.loads(output_file.read_text())
                # Arjun's JSON output is a dictionary where keys are URLs
                urls_with_params = list(results.keys())
                log.info(f"Arjun found {len(urls_with_params)} URLs with potential parameters.")

                # 3. ADD THIS CALL
                self._parse_and_send_report(str(output_file), target_url)

                return urls_with_params
            return [target_url] # Fallback to original URL
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as e:
            log.error(f"Arjun failed to run on {target_url}: {e.stderr or e}")
            return [target_url] # Fallback to original URL
        except Exception as e:
            log.error(f"An unexpected error occurred with Arjun: {e}")
            return [target_url]
