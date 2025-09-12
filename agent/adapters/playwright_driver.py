import logging
import asyncio
from typing import List, Optional
from urllib.parse import urljoin, urlparse
from pathlib import Path
from datetime import datetime
from playwright.async_api import async_playwright
from agent.types import PlaywrightAction

log = logging.getLogger("driver")

class BrowserDriver:
    """
    Playwright browser driver with proxy support and same-origin enforcement.
    """
    def __init__(self, proxy_host: str, proxy_port: int, headful: bool = False, enable_proxy: bool = True, enforce_same_origin: bool = True):
        self.proxy_host = proxy_host
        self.proxy_port = proxy_port
        self.headful = headful
        self.enable_proxy = enable_proxy
        self.enforce_same_origin = enforce_same_origin
        self._context = None
        self._page = None
        self._browser = None
        self._playwright = None

    async def __aenter__(self):
        self._playwright = await async_playwright().start()
        proxy_settings = {"server": f"http://{self.proxy_host}:{self.proxy_port}"} if self.enable_proxy else None
        if not self.enable_proxy:
            log.warning("Proxy disabled for this run (ZAP not ready).")

        self._browser = await self._playwright.chromium.launch(
            headless=not self.headful,
            proxy=proxy_settings
        )
        self._context = await self._browser.new_context(ignore_https_errors=True)
        self._page = await self._context.new_page()
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        if self._page:
            await self._page.close()
        if self._context:
            await self._context.close()
        if self._browser:
            await self._browser.close()
        if self._playwright:
            await self._playwright.stop()

    def _normalize(self, url: str, base_url: str) -> str:
        """Normalize URL to absolute form."""
        return urljoin(base_url, url)

    async def crawl(self, start_url: str, max_depth: int = 2, max_pages: int = 10) -> List[str]:
        """
        Crawl starting from URL, respecting depth and page limits.
        Returns list of visited URLs.
        """
        visited = set()
        to_visit = [(start_url, 0)]  # (url, depth)
        base_domain = urlparse(start_url).netloc

        log.info(f"Navigating: {start_url} (depth 0)")
        while to_visit and len(visited) < max_pages:
            url, depth = to_visit.pop(0)
            if url in visited or depth > max_depth:
                continue

            try:
                await self._page.goto(url, wait_until="networkidle")
                visited.add(url)

                if depth < max_depth:
                    links = await self._page.eval_on_selector_all("a[href]", """
                        elements => elements.map(el => el.href)
                    """)

                    for link in links:
                        normalized = self._normalize(link, url)
                        if normalized not in visited:
                            # Same-origin check
                            if not self.enforce_same_origin or urlparse(normalized).netloc == base_domain:
                                to_visit.append((normalized, depth + 1))
                                if len(visited) < max_pages:
                                    log.info(f"Navigating: {normalized} (depth {depth + 1})")

            except Exception as e:
                log.warning(f"Failed to crawl {url}: {e}")
                continue

        return list(visited)

    async def login(
        self,
        login_url: str,
        username: Optional[str],
        password: Optional[str],
        user_selector: str,
        pass_selector: str,
        submit_selector: str,
    ):
        """Navigates to the login page and performs authentication using configurable selectors."""
        if not username or not password:
            log.warning("Username or password not provided, skipping login.")
            return

        log.info(f"Attempting to log in as '{username}' at {login_url}")
        await self._page.goto(login_url)
        
        try:
            log.info(f"Filling username with selector: '{user_selector}'")
            await self._page.locator(user_selector).fill(username)

            log.info(f"Filling password with selector: '{pass_selector}'")
            await self._page.locator(pass_selector).fill(password)

            log.info(f"Clicking submit with selector: '{submit_selector}'")
            await self._page.locator(submit_selector).click()

            await self._page.wait_for_load_state("networkidle", timeout=15000)
            log.info("Login submitted. The browser is now in an authenticated state.")
            
            # Save session state after successful login
            session_path = f"logs/user_session_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.json"
            await self.save_session_state(session_path)
            log.info(f"Session state saved to {session_path}")
        except Exception as e:
            log.error(f"Login failed: {e}")
            # Optionally, take a screenshot on failure for debugging
            screenshot_path = Path(f"logs/login_failure_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.png")
            await self._page.screenshot(path=screenshot_path)
            log.error(f"Screenshot of the failed login page saved to: {screenshot_path}")

    async def save_session_state(self, path: str):
        """Saves the current browser context's state to a file."""
        log.info(f"Saving session state to {path}")
        await self._context.storage_state(path=path)

    async def new_authenticated_context(self, state_path: str):
        """Closes the current context and page, and creates a new one from a saved state."""
        log.info(f"Loading session state from {state_path}")
        await self._page.close()
        await self._context.close()
        self._context = await self._browser.new_context(storage_state=state_path, ignore_https_errors=True)
        self._page = await self._context.new_page()

    async def execute_interactive_fuzz(self, actions: list[PlaywrightAction]) -> bool:
        """Executes a series of Playwright actions and listens for an alert dialog."""
        alert_triggered = asyncio.Event()

        def handle_dialog(dialog):
            log.warning(f"XSS CONFIRMED: An alert dialog appeared with message: '{dialog.message}'")
            alert_triggered.set()
            asyncio.create_task(dialog.accept())

        self._page.on("dialog", handle_dialog)
        
        log.info(f"Executing interactive fuzzing plan with {len(actions)} steps...")
        try:
            for action in actions:
                log.info(f"  - Action: {action.action}, Selector: {action.selector}, Payload: {action.payload}")
                if action.action == "type":
                    await self._page.locator(action.selector).fill(action.payload)
                elif action.action == "click":
                    await self._page.locator(action.selector).click()
                elif action.action == "wait_for_selector":
                    await self._page.wait_for_selector(action.selector, timeout=action.timeout)
                elif action.action == "wait_for_event":
                    if action.event == "alert":
                        try:
                            await asyncio.wait_for(alert_triggered.wait(), timeout=action.timeout / 1000.0)
                            self._page.remove_listener("dialog", handle_dialog)
                            return True # Vulnerability confirmed
                        except asyncio.TimeoutError:
                            log.info("Fuzzing action completed, but no alert dialog was triggered.")
        except Exception as e:
            log.error(f"Error during interactive fuzz execution: {e}")
        
        self._page.remove_listener("dialog", handle_dialog)
        return False # No vulnerability confirmed

    async def execute_visual_fuzz(self, actions: list) -> bool:
        """
        Executes a series of visual-based actions using coordinate targeting.
        
        Args:
            actions: List of visual actions with target_box coordinates
            
        Returns:
            True if a vulnerability was confirmed (alert dialog appeared)
        """
        alert_triggered = asyncio.Event()

        def handle_dialog(dialog):
            log.warning(f"XSS CONFIRMED: An alert dialog appeared with message: '{dialog.message}'")
            alert_triggered.set()
            asyncio.create_task(dialog.accept())

        self._page.on("dialog", handle_dialog)
        
        log.info(f"Executing visual fuzzing plan with {len(actions)} actions...")
        try:
            for action in actions:
                action_type = action.get("action")
                target_box = action.get("target_box", [])
                payload = action.get("payload", "")
                description = action.get("description", "")
                
                if len(target_box) != 4:
                    log.warning(f"Invalid target_box coordinates: {target_box}")
                    continue
                
                x, y, w, h = target_box
                center_x = x + w // 2
                center_y = y + h // 2
                
                log.info(f"  - {action_type}: {description} at ({center_x}, {center_y})")
                
                if action_type == "click":
                    await self._page.mouse.click(center_x, center_y)
                    await self._page.wait_for_timeout(500)  # Small delay after click
                    
                elif action_type == "type":
                    # Click first to focus the element
                    await self._page.mouse.click(center_x, center_y)
                    await self._page.wait_for_timeout(200)
                    
                    # Clear existing content and type payload
                    await self._page.keyboard.press("Control+a")
                    await self._page.keyboard.type(payload)
                    await self._page.wait_for_timeout(500)
                    
                elif action_type == "wait":
                    # Wait for potential alert dialog
                    try:
                        await asyncio.wait_for(alert_triggered.wait(), timeout=3.0)
                        self._page.remove_listener("dialog", handle_dialog)
                        return True  # Vulnerability confirmed
                    except asyncio.TimeoutError:
                        log.info("No alert dialog appeared after visual action")
                        
        except Exception as e:
            log.error(f"Error during visual fuzz execution: {e}")
        
        self._page.remove_listener("dialog", handle_dialog)
        return False  # No vulnerability confirmed

    async def execute_fuzz_test_case(self, test_case) -> bool:
        """
        Executes a single FuzzTestCase and checks for vulnerabilities.
        
        Args:
            test_case: FuzzTestCase object containing actions to execute
            
        Returns:
            True if a vulnerability was confirmed (alert dialog appeared)
        """
        alert_triggered = asyncio.Event()

        def handle_dialog(dialog):
            log.warning(f"VULNERABILITY CONFIRMED: An alert dialog appeared with message: '{dialog.message}'")
            alert_triggered.set()
            asyncio.create_task(dialog.accept())

        self._page.on("dialog", handle_dialog)
        
        log.info(f"Executing test case: {test_case.description}")
        try:
            for action in test_case.actions:
                log.info(f"  - Action: {action.action}, Selector: {action.selector}, Payload: {action.payload}")
                
                if action.action == "type":
                    await self._page.locator(action.selector).fill(action.payload)
                elif action.action == "click":
                    await self._page.locator(action.selector).click()
                elif action.action == "wait_for_selector":
                    await self._page.wait_for_selector(action.selector, timeout=action.timeout)
                elif action.action == "wait_for_event":
                    if action.event == "alert":
                        try:
                            await asyncio.wait_for(alert_triggered.wait(), timeout=action.timeout / 1000.0)
                            self._page.remove_listener("dialog", handle_dialog)
                            return True  # Vulnerability confirmed
                        except asyncio.TimeoutError:
                            log.info("Test case completed, but no alert dialog was triggered.")
                            
        except Exception as e:
            log.error(f"Error during test case execution: {e}")
        
        self._page.remove_listener("dialog", handle_dialog)
        return False  # No vulnerability confirmed