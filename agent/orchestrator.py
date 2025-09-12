import json
import logging
import sys
import time
from datetime import datetime
from pydantic import ValidationError
from agent.adapters.zap_client import ZAPClient
from agent.adapters.playwright_driver import BrowserDriver
from agent.adapters.nuclei_runner import NucleiRunner
from agent.adapters.tech_scanner import TechScanner
from agent.adapters.vulnerability_verifier import VulnerabilityVerifier
from agent.agents.xss_hunter import XSSHunter
from agent.agents.interactive_fuzzer import VisionFuzzer, SemanticFuzzer
from agent.agents.api_sentinel import APISentinel
from agent.reporting.report_generator import write_markdown, write_json
from agent.models import Decision
from agent.triage import format_alerts_for_llm, triage_alerts_with_llm
from agent.types import VerificationResult, FuzzingResult
from agent.database import SessionLocal
from agent import models

log = logging.getLogger("orch")

class Orchestrator:
    def __init__(self, settings):
        self.s = settings
        self.zap = ZAPClient(self.s.zap_host, self.s.zap_port, self.s.zap_api_key)
        self.nuclei = NucleiRunner()
        self.nuclei.update_templates()  # Update templates at startup
        self.tech_scanner = TechScanner()
        self.verifier = VulnerabilityVerifier()
        self.xss_hunter = XSSHunter()
        self.vision_fuzzer = VisionFuzzer()
        self.semantic_fuzzer = SemanticFuzzer()
        self.api_sentinel = APISentinel()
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

        # The ZAP client now manages the entire authenticated scan process.
        fuzzing_results = []
        idor_results = []
        
        # Check if we have multi-user credentials for IDOR testing
        if self.s.app_user_a_username and self.s.app_user_a_password and self.s.app_user_b_username and self.s.app_user_b_password:
            log.info("Multi-user credentials detected. Running Access Control Sentinel for IDOR testing...")
            async with BrowserDriver(self.s.zap_host, self.s.zap_port, self.s.headful) as driver:
                idor_results = await self.api_sentinel.run(self.s, driver)
                if idor_results:
                    log.critical(f"🔥 Access Control Sentinel found {len(idor_results)} IDOR vulnerabilities!")
                else:
                    log.info("Access Control Sentinel completed, no IDOR vulnerabilities confirmed.")
        
        if self.s.app_username and self.s.app_password:
            self.zap.setup_scan(
                str(self.s.target_url),
                str(self.s.target_url), # Assuming target is the login page
                self.s.app_login_success_regex,
                self.s.app_username,
                self.s.app_password
            )
            # Use the powerful Ajax Spider for authenticated crawling
            self.zap.run_ajax_spider(str(self.s.target_url))
            
            # Execute INTERACTIVE_FUZZ step with our new SemanticFuzzer (authenticated)
            log.info("Executing: INTERACTIVE_FUZZ - Authenticated: Performing interactive fuzzing on discovered forms.")
            async with BrowserDriver(self.s.zap_host, self.s.zap_port, self.s.headful) as driver:
                # Login first
                await driver.login(
                    str(self.s.target_url),
                    self.s.app_username,
                    self.s.app_password,
                    self.s.app_login_user_selector,
                    self.s.app_login_pass_selector,
                    self.s.app_login_submit_selector
                )
                fuzzing_results = await self.semantic_fuzzer.run(str(self.s.target_url), driver)
                if fuzzing_results:
                    log.info(f"SemanticFuzzer found {len(fuzzing_results)} vulnerabilities!")
                else:
                    log.info("SemanticFuzzer completed, no vulnerabilities confirmed.")
        else:
            log.info("No credentials provided, proceeding with an unauthenticated scan.")
            # Unauthenticated: Use Playwright crawl + traditional spider
            fuzzing_results = []
            async with BrowserDriver(self.s.zap_host, self.s.zap_port, self.s.headful) as driver:
                await driver.crawl(str(self.s.target_url), self.s.max_depth, self.s.max_pages)
                
                # Execute INTERACTIVE_FUZZ step with our new SemanticFuzzer
                log.info("Executing: INTERACTIVE_FUZZ - Baseline: Performing interactive fuzzing on discovered forms.")
                fuzzing_results = await self.semantic_fuzzer.run(str(self.s.target_url), driver)
                if fuzzing_results:
                    log.info(f"SemanticFuzzer found {len(fuzzing_results)} vulnerabilities!")
                else:
                    log.info("SemanticFuzzer completed, no vulnerabilities confirmed.")
                    
            # Traditional ZAP spider can still be useful here
            self.zap.zap.spider.scan(str(self.s.target_url))

        # The active scan will be authenticated if setup_scan was called
        if self.s.app_username and self.s.app_password:
            self.zap.run_active_scan()
        else:
            # Unauthenticated active scan
            self.zap.zap.ascan.scan(str(self.s.target_url))
            while int(self.zap.zap.ascan.status()) < 100:
                log.info(f"Active scan progress: {self.zap.zap.ascan.status()}%")
                time.sleep(10)
            log.info("Active scan complete.")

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
            verification_plan = [Decision.model_validate(item) for item in json.loads(verification_plan_str)]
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

        # Initialize results
        xss_findings, nuclei_results = [], []
        
        # Combine fuzzing results with IDOR results
        all_fuzzing_results = fuzzing_results + idor_results
        
        # Add fuzzing results to database
        for result in all_fuzzing_results:
            vuln = models.Vulnerability(
                name=result.get('finding', 'Fuzzing Result'),
                description=result.get('description', ''),
                severity=result.get('severity', 'Medium'),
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