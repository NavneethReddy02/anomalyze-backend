import logging
from pathlib import Path
from agent.adapters.arjun_runner import ArjunRunner
from agent.adapters.dalfox_runner import DalfoxRunner

log = logging.getLogger("xss_hunter")

class XSSHunter:
    def __init__(self):
        self.arjun = ArjunRunner()
        self.dalfox = DalfoxRunner()

    def run(self, target_url: str) -> list[dict]:
        """
        Executes the full, multi-stage XSS hunting workflow.
        Returns a list of XSS findings from Dalfox.
        """
        log.info(f"Executing specialist XSS Hunter workflow for: {target_url}")

        # STAGE 1: Deep Parameter Discovery
        urls_to_scan = self.arjun.discover(target_url)
        
        if not urls_to_scan:
            log.warning("Arjun found no URLs to scan. Aborting XSS hunt.")
            return []

        # STAGE 2: Targeted Fuzzing with Specialist Scanner
        # Write the discovered URLs to a temporary file for Dalfox to consume
        targets_file = Path("logs/xss_targets.txt")
        targets_file.write_text("\n".join(urls_to_scan))
        
        dalfox_findings = self.dalfox.scan(str(targets_file), is_file=True)

        if not dalfox_findings:
            log.info("XSS Hunter completed, no potential vulnerabilities found by Dalfox.")
            return []

        # STAGE 3: LLM Analysis & Verification (Future Work)
        # For now, we return all Dalfox findings directly.
        log.info(f"XSS Hunter finished. Found {len(dalfox_findings)} potential findings.")
        
        return dalfox_findings
