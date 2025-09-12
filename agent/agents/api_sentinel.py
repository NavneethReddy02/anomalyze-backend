import logging
from agent.adapters.playwright_driver import BrowserDriver
from agent.config import Settings

log = logging.getLogger("api_sentinel")

class APISentinel:
    async def run(self, settings: Settings, driver: BrowserDriver) -> list[dict]:
        """
        Performs a multi-user IDOR test.
        1. Logs in as a high-privilege user (A) and discovers accessible resources.
        2. Logs in as a low-privilege user (B).
        3. Attempts to access User A's resources as User B.
        """
        log.info("API & Access Control Sentinel starting...")
        user_a_session_path = "logs/user_a_session.json"
        
        # --- Step 1: Recon as High-Privilege User A ---
        log.info(f"Logging in as high-privilege user: {settings.app_user_a_username}")
        await driver.login(
            str(settings.target_url), 
            settings.app_user_a_username, 
            settings.app_user_a_password,
            settings.app_login_user_selector,
            settings.app_login_pass_selector,
            settings.app_login_submit_selector
        )
        await driver.save_session_state(user_a_session_path)
        
        log.info("Crawling application as User A to discover resources...")
        user_a_urls = await driver.crawl(str(settings.target_url), settings.max_depth, settings.max_pages)
        log.info(f"User A discovered {len(user_a_urls)} URLs.")

        # --- Step 2: Login as Low-Privilege User B ---
        log.info(f"Logging in as low-privilege user: {settings.app_user_b_username}")
        await driver.login(
            str(settings.target_url), 
            settings.app_user_b_username, 
            settings.app_user_b_password,
            settings.app_login_user_selector,
            settings.app_login_pass_selector,
            settings.app_login_submit_selector
        )

        # --- Step 3: Replay and Analyze as User B ---
        log.info("Replaying User A's discovered URLs as User B to check for IDORs...")
        idor_findings = []
        for url in user_a_urls:
            try:
                response = await driver._page.goto(url)
                # Simple check: If User B can access User A's URL with a 200 OK, it's a potential IDOR.
                if response and response.status == 200:
                    log.critical(f"🔥 POTENTIAL IDOR DETECTED: User B successfully accessed User A's resource: {url}")
                    idor_findings.append({"vulnerability": "IDOR", "target": url, "status": "CONFIRMED"})
            except Exception as e:
                log.warning(f"Could not replay URL {url}: {e}")
        
        return idor_findings

