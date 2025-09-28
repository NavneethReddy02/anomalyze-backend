import json
import logging
import sys
import time
from datetime import datetime
from pydantic import ValidationError
from agent.adapters.zap_client import ZAPClient
from agent.adapters.defectdojo_adapter import upload_scan_results
from agent.adapters.playwright_driver import BrowserDriver
from agent.adapters.nuclei_runner import NucleiRunner
from agent.adapters.tech_scanner import TechScanner
from agent.adapters.vulnerability_verifier import VulnerabilityVerifier
from agent.agents.xss_hunter import XSSHunter
from agent.agents.interactive_fuzzer import VisionFuzzer
from agent.agents.semantic_fuzzer import SemanticFuzzer
# Authentication and IDOR testing removed
from agent.reporting.report_generator import write_markdown, write_json
from agent.models import Decision
from agent.triage import format_alerts_for_llm, triage_alerts_with_llm, parse_llm_response_resilient
from agent.types import VerificationResult, FuzzingResult
from agent.database import SessionLocal
from agent import models

log = logging.getLogger("orch")

class Orchestrator:
    def __init__(self, settings):
        self.s = settings
        self.zap = ZAPClient(self.s.zap_host, self.s.zap_port, self.s.zap_api_key)
        self.nuclei = NucleiRunner()
        # Update templates if enabled in configuration
        if self.s.nuclei_update_templates:
            try:
                self.nuclei.update_templates()
            except Exception as e:
                log.warning(f"Template update failed, continuing with existing templates: {e}")
        else:
            log.info("Skipping Nuclei template update (disabled in configuration)")
        self.tech_scanner = TechScanner()
        self.verifier = VulnerabilityVerifier()
        self.xss_hunter = XSSHunter()
        self.vision_fuzzer = VisionFuzzer()
        self.driver = BrowserDriver(settings=self.s, proxy_host=self.s.zap_host, proxy_port=self.s.zap_port, headful=self.s.headful)
        self.semantic_fuzzer = SemanticFuzzer(self.driver)
        # Authentication and IDOR testing removed
        self.zap_ready = self._check_zap_availability()

        if not self.zap_ready:
            log.error("ZAP is not available. Aborting scan.")
            log.error("Please ensure the ZAP Docker container is running and reachable.")
            sys.exit(1)

        # Create a new, clean ZAP session for this scan
        try:
            log.info("Creating a new, clean ZAP session for this scan...")
            # Use a unique name for the session, though not strictly required
            session_name = f"scan_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}"
            self.zap.zap.core.new_session(name=session_name, overwrite=True)
            log.info(f"New ZAP session '{session_name}' created successfully.")
        except Exception as e:
            log.error(f"Failed to create a new ZAP session: {e}. Aborting.")
            sys.exit(1)

    def _check_zap_availability(self) -> bool:
        try:
            version = self.zap.zap.core.version
            log.info(f"Connected to ZAP v{version} successfully.")
            return True
        except Exception as e:
            log.error(f"Failed to connect to ZAP: {e}")
            return False

    def _load_default_plan(self):
        """Load fallback decisions from agent/default_plan.json and replace target placeholders."""
        try:
            with open("agent/default_plan.json", "r") as f:
                plan_json = json.load(f)
                for item in plan_json:
                    if "target" in item and item["target"] == "TARGET_URL_PLACEHOLDER":
                        item["target"] = str(self.s.target_url)
                return [Decision.model_validate(item) for item in plan_json]
        except Exception as e:
            log.error(f"FATAL: Could not load default_plan.json. Error: {e}")
            return []

    async def run(self):
        log.info(f"Starting scan for {self.s.target_url}")

        # Get database session
        db = SessionLocal()
        
        # Create scan entry
        scan_entry = models.ScanResult(target_url=str(self.s.target_url))
        db.add(scan_entry)
        db.commit()
        db.refresh(scan_entry)

        # Run unauthenticated scan process
        fuzzing_results = []
        idor_results = []  # authentication/IDOR removed - keep placeholder

        run_fuzzer = True
        
        log.info("Starting unauthenticated scan workflow...")
        async with self.driver as driver:
            # Step 1: Initial navigation
            reached = await driver._goto_with_retries(str(self.s.target_url))
            if not reached:
                log.warning("Primary page not reached. Skipping SemanticFuzzer and continuing with passive/active scans.")
                run_fuzzer = False
            
            # Step 2: Crawl if navigation succeeded
            if run_fuzzer:
                await driver.crawl(str(self.s.target_url), self.s.max_depth, self.s.max_pages)
                
                # Step 3: Semantic fuzzing
                log.info("Executing semantic fuzzing on discovered forms...")
                fuzzing_results = await self.semantic_fuzzer.run(str(self.s.target_url), driver)
                if fuzzing_results:
                    log.info(f"SemanticFuzzer found {len(fuzzing_results)} vulnerabilities!")
                else:
                    log.info("SemanticFuzzer completed, no vulnerabilities confirmed.")
            else:
                fuzzing_results = []
                idor_results = []  # authentication/IDOR removed - keep placeholder

                
        # Step 4: Traditional ZAP spider
        self.zap.zap.spider.scan(str(self.s.target_url))

        # --- Run Specialist XSS Hunter (Arjun + Dalfox) ---
        log.info("Running specialist XSS Hunter workflow...")
        dalfox_report_path = self.xss_hunter.run(str(self.s.target_url))
        if dalfox_report_path:
            log.info("Uploading Dalfox scan results from XSS Hunter to DefectDojo...")
            product_name = self.s.target_url.host or "Unknown Host"
            upload_scan_results(
                product_name=product_name,
                engagement_name=f"Scan of {self.s.target_url}",
                scanner_name="dalfox scan",
                report_file_path=dalfox_report_path,
                settings=self.s
            )

        # Run unauthenticated active scan
        self.zap.zap.ascan.scan(str(self.s.target_url))
        while int(self.zap.zap.ascan.status()) < 100:
            log.info(f"Active scan progress: {self.zap.zap.ascan.status()}%")
            time.sleep(10)
        log.info("Active scan complete.")

        # Generate and upload ZAP report
        from pathlib import Path
        Path("logs").mkdir(exist_ok=True)
        zap_report_path = "logs/zap_report.xml"
        zap_report_path = self.zap.save_report(zap_report_path, "XML")
        if zap_report_path:
            log.info("Uploading ZAP scan results to DefectDojo...")
            product_name = self.s.target_url.host or "Unknown Host"
            upload_scan_results(
                product_name=product_name,
                engagement_name=f"Scan of {self.s.target_url}",
                scanner_name="ZAP Scan",
                report_file_path=zap_report_path,
                settings=self.s
            )

        # Run Nuclei scan and upload results
        log.info("Running Nuclei scan...")
        nuclei_results = self.nuclei.run(str(self.s.target_url))
        nuclei_output_path = "logs/nuclei.json"
        if Path(nuclei_output_path).exists():
            log.info("Uploading Nuclei scan results to DefectDojo...")
            product_name = self.s.target_url.host or "Unknown Host"
            upload_scan_results(
                product_name=product_name,
                engagement_name=f"Scan of {self.s.target_url}",
                scanner_name="Nuclei Scan",
                report_file_path=nuclei_output_path,
                settings=self.s
            )

        # --- Reporting Stage ---
        log.info("All scans complete. Collecting and triaging results...")
        alerts = self.zap.get_alerts()
        
        # Add ZAP alerts to database
        for alert in alerts:
            vuln = models.Vulnerability(
                name=alert.get('alert', 'Unknown'),
                description=alert.get('description', ''),
                severity=alert.get('risk', 'Informational'),
                scan_id=scan_entry.id
            )
            db.add(vuln)
        
        # ... (The rest of the reporting logic remains the same)
        # Preserve existing triage, verification, and report generation
        llm_prompt = format_alerts_for_llm(alerts, str(self.s.target_url))
        system_prompt = (
            "You are a security analyst AI. Your sole task is to triage ZAP alerts into a specific JSON format. "
            "Analyze the user-provided alerts and provide a summary and identify verifiable findings (e.g., 'SQL Injection'). "
            "Your response MUST be ONLY a valid JSON object with two keys: 'summary' (a brief text overview) and 'verifiable_findings' (a list of objects). "
            "Each object in 'verifiable_findings' must have 'type' and 'target' keys. "
            "If no findings are verifiable, the 'verifiable_findings' list MUST be an empty array: `[]`. "
            "Do not include any conversational text, apologies, or markdown formatting like ```json."
        )
        triaged_summary = triage_alerts_with_llm(llm_prompt, system_prompt)
        
        try:
            triage_data = json.loads(triaged_summary or '{}')
            log.info(f"LLM Triage Summary:\n{triage_data.get('summary', 'No summary provided.')}")
        except json.JSONDecodeError:
            log.error("Failed to parse triage summary from LLM. Proceeding without verification.")
            triage_data = {}

        verification_results = []
        try:
            verification_system_prompt = (
                "You are a security verification planner AI. Your sole task is to create a verification plan from the triage analysis provided. "
                "The available action types are: VERIFY_SQLI. "
                "From the 'verifiable_findings' list in the JSON below, create a `Decision` object for each item. "
                "Your response MUST be ONLY a valid JSON array of `Decision` objects. "
                "**Crucially, if the 'verifiable_findings' list is empty, you MUST return an empty array: `[]`. Do not invent or hallucinate findings.**"
            )
            verification_user_prompt = f"--- TRIAGE ANALYSIS ---\n{triaged_summary}"
            verification_plan_str = triage_alerts_with_llm(verification_user_prompt, verification_system_prompt)
            decisions_data = parse_llm_response_resilient(verification_plan_str)
            verification_plan = [Decision.model_validate(item) for item in decisions_data]
            for decision in verification_plan:
                if decision.type == "VERIFY_SQLI" and hasattr(decision, 'target'):
                    result = await self.verifier.verify_time_based_sqli(str(decision.target))
                    verification_results.append({
                        "finding": "Time-Based SQLi",
                        "target": str(decision.target),
                        "status": result
                    })
                    # Add to database
                    vuln = models.Vulnerability(
                        name="Time-Based SQLi",
                        description=f"SQL injection vulnerability verified at {decision.target}",
                        severity="High",
                        scan_id=scan_entry.id
                    )
                    db.add(vuln)
        except Exception as e:
            log.info(f"Could not generate or execute a verification plan: {e}")

        # Add fuzzing results to database
        for result in fuzzing_results:
            vuln = models.Vulnerability(
                name=getattr(result, "reason", "Fuzzing Result"),
                description=(result.test_case.get("description", "") if getattr(result, "test_case", None) else ""),
                severity=("High" if getattr(result, "is_vulnerable", False) else "Info"),
                scan_id=scan_entry.id
            )
            db.add(vuln)
        
        # Commit all database changes
        db.commit()
        
        # Note: fuzzing_results from SemanticFuzzer are handled above in the crawling phase
        mdf = write_markdown(scan_entry.id)
        jsf = write_json(scan_entry.id)
        log.info("Reports written successfully.")

        
        # Close database session
        db.close()
        
        return mdf, jsf