import logging
from pathlib import Path
from typing import Optional
from agent.adapters.arjun_runner import ArjunRunner
from agent.adapters.dalfox_runner import DalfoxRunner

log = logging.getLogger("xss_hunter")

class XSSHunter:
    def __init__(self):
        self.arjun = ArjunRunner()
        self.dalfox = DalfoxRunner()

    def run(self, target_url: str) -> Optional[str]:
        """
        Executes the full, multi-stage XSS hunting workflow.
        Returns the file path to the Dalfox JSON report.
        """
        log.info(f"Executing specialist XSS Hunter workflow for: {target_url}")

        # STAGE 1: Deep Parameter Discovery
        urls_to_scan = self.arjun.discover(target_url)
        
        if not urls_to_scan:
            log.warning("Arjun found no URLs to scan. Aborting XSS hunt.")
            return None

        # STAGE 2: Targeted Fuzzing with Specialist Scanner
        targets_file = Path("logs/xss_targets.txt")
        targets_file.parent.mkdir(exist_ok=True)
        targets_file.write_text("\n".join(urls_to_scan))
        
        # This now returns a file path instead of a list
        dalfox_report_path = self.dalfox.scan(str(targets_file), is_file=True)

        if not dalfox_report_path:
            log.info("XSS Hunter completed, no potential vulnerabilities found by Dalfox.")
            return None

        log.info(f"XSS Hunter finished. Dalfox report saved to {dalfox_report_path}")
        return dalfox_report_path
