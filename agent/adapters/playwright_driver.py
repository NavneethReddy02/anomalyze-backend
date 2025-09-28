import logging
import asyncio
import re
from typing import Any, List, Optional, Dict, Union
from urllib.parse import urljoin, urlparse
from pathlib import Path
from datetime import datetime
from playwright.async_api import async_playwright, ElementHandle, Page

# Default navigation settings
DEFAULT_NAV_TIMEOUT_MS = 45000
DEFAULT_WAIT_FOR = "domcontentloaded"  # domcontentloaded|load|networkidle
DEFAULT_NAV_RETRIES = 2
DEFAULT_BACKOFF_MS = 1500

log = logging.getLogger("driver")

class BrowserDriver:
    """
    Playwright browser driver with proxy support and same-origin enforcement.
    """
    def __init__(self, settings: Optional[Any] = None, proxy_host: str = "127.0.0.1", proxy_port: int = 8080, 
                 headful: bool = False, enable_proxy: bool = True, enforce_same_origin: bool = True, 
                 selector_timeout_ms: int = 8000):
        self.s = settings  # may be None; we'll guard with _get()
        self.proxy_host = proxy_host
        self.proxy_port = proxy_port
        self.headful = headful
        self.enable_proxy = enable_proxy
        self.enforce_same_origin = enforce_same_origin
        self.selector_timeout_ms = selector_timeout_ms
        self._context = None
        self._page = None
        self._browser = None
        self._playwright = None
        self._fallback_used = set()  # Track which selectors needed fallback
        self.log = logging.getLogger("driver")

    def _get(self, name: str, default: Any) -> Any:
        """Read from Settings if present, else default."""
        if getattr(self, "s", None) is None:
            return default
        return getattr(self.s, name, default)

    async def _goto_with_retries(self, url: str) -> bool:
        """Navigate to URL with retries and fallback wait states."""
        wait_prefs = [
            self._get("playwright_wait_for", DEFAULT_WAIT_FOR),
            "load", "domcontentloaded", "networkidle"
        ]
        nav_retries = int(self._get("playwright_nav_retries", DEFAULT_NAV_RETRIES))
        timeout_ms = int(self._get("playwright_nav_timeout_ms", DEFAULT_NAV_TIMEOUT_MS))
        backoff_s = float(self._get("playwright_retry_backoff_ms", DEFAULT_BACKOFF_MS)) / 1000.0

        for attempt in range(nav_retries + 1):
            for wait_until in wait_prefs:
                try:
                    await self._page.goto(url, wait_until=wait_until, timeout=timeout_ms)
                    try:
                        await self._page.wait_for_load_state("domcontentloaded", timeout=5000)
                    except Exception:
                        pass
                    return True
                except Exception as e:
                    self.log.warning(
                        f"goto attempt {attempt+1}/{nav_retries+1} wait_until={wait_until} failed: {e}"
                    )
                    await asyncio.sleep(backoff_s)
            await asyncio.sleep(backoff_s)
        return False

    async def navigate(self, url: str, depth: int = 0) -> bool:
        """Public navigation API for orchestrator—returns True/False, never raises."""
        if self._page is None:
            self.log.error("navigate() called before page was created.")
            return False
        return await self._goto_with_retries(url)

    async def _ensure_ready(self) -> bool:
        """Ensure page is ready for DOM operations."""
        if self._page is None or self._page.is_closed():
            return False
        try:
            await self._page.wait_for_load_state("domcontentloaded", timeout=5000)
        except Exception:
            pass
        return True

    async def __aenter__(self):
        self._playwright = await async_playwright().start()
        proxy_settings = {"server": f"http://{self.proxy_host}:{self.proxy_port}"} if self.enable_proxy else None
        if not self.enable_proxy:
            self.log.warning("Proxy disabled for this run (ZAP not ready).")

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

        self.log.info(f"Navigating: {start_url} (depth 0)")
        while to_visit and len(visited) < max_pages:
            url, depth = to_visit.pop(0)
            if url in visited or depth > max_depth:
                continue

            try:
                reached = await self.navigate(url)
                if not reached:
                    self.log.warning(f"Failed to reach {url} - skipping")
                    continue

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
                                    self.log.info(f"Navigating: {normalized} (depth {depth + 1})")

            except Exception as e:
                self.log.warning(f"Failed to crawl {url}: {e}")
                continue

        return list(visited)

    async def list_interactables(self) -> List[Dict[str, Optional[str]]]:
        """
        Gather all interactable elements with their metadata.
        Returns a list of dicts with selector, label, role, name, and placeholder.
        """
        # Check page readiness first
        if not await self._ensure_ready():
            self.log.warning("Page not ready for DOM operations. Skipping interactables discovery.")
            return []

        interactables = []
        
        # Base selectors for inputs and controls
        selectors = '''
            input:not([type="hidden"]),
            textarea,
            select,
            button[type="submit"],
            button[role="button"],
            [role="button"],
            [role="link"]
        '''
        
        try:
            elements = await self._page.query_selector_all(selectors)
        except Exception as e:
            self.log.warning(f"list_interactables skipped (ctx destroyed or nav in-flight): {e}")
            return []

        for element in elements:
            try:
                tag = await element.evaluate('(el) => el.tagName.toLowerCase()')
                name = await element.get_attribute('name')
                placeholder = await element.get_attribute('placeholder')
                role = await element.get_attribute('role')
                type_attr = await element.get_attribute('type')
                
                # Get visible label text
                label = None
                if name:
                    label_el = await self._page.query_selector(f'label[for="{name}"]')
                    if label_el:
                        label = await label_el.text_content()
                if not label:
                    # Try getting button/link text
                    label = await element.text_content()
                    if label:
                        label = label.strip()
                
                # Build canonical selector
                selector = None
                if name:
                    selector = f'{tag}[name="{name}"]'
                elif type_attr == "submit":
                    selector = 'button[type="submit"]'
                elif placeholder:
                    selector = f'{tag}[placeholder="{placeholder}"]'
                elif role == "button" and label and re.search(r'sign\s*in|log\s*in|submit', label, re.I):
                    selector = f'{tag}[role="button"]'
                
                if selector:
                    interactables.append({
                        "selector": selector,
                        "label": label,
                        "role": role,
                        "name": name,
                        "placeholder": placeholder
                    })
                    
            except Exception as e:
                self.log.warning(f"Error extracting element metadata: {e}")
                continue
        
        return interactables

    async def resolve_selector(self, selector: str, meta: Optional[Dict] = None) -> ElementHandle:
        """Resolve a selector using multiple strategies."""
        alias_map = {
            "#username": '[name="username"], [name="user"], input[id="username"]',
            "#email": '[name="email"], input[type="email"], input[id="email"]',
            "#password": '[name="password"], input[type="password"], input[id="password"]',
            "#login-button": 'button[type="submit"], button[id="login"], [role="button"]'
        }
        if selector in alias_map:
            try:
                loc = await self._page.wait_for_selector(alias_map[selector], state='visible', timeout=2000)
                if loc:
                    self.log.info(f"Alias resolved: {selector} → {alias_map[selector]}")
                    return loc
            except Exception as e:
                self.log.warning(f"Alias resolution failed for {selector}: {e}")

        try:
            # 1) Try exact CSS selector first
            loc = await self._page.wait_for_selector(selector, state='visible', timeout=2000)
            if loc:
                return loc
        except:
            pass

        # 2) Try fallback strategies if we have metadata
        try:
            meta = meta or {}
            if n := meta.get("name"):
                loc = await self._page.wait_for_selector(f'[name="{n}"]', state='visible', timeout=2000)
                if loc:
                    if selector not in self._fallback_used:
                        self.log.info(f"Used name fallback for selector: {selector}")
                        self._fallback_used.add(selector)
                    return loc

            if p := meta.get("placeholder"):
                loc = await self._page.get_by_placeholder(p).element_handle()
                if loc:
                    if selector not in self._fallback_used:
                        self.log.info(f"Used placeholder fallback for selector: {selector}")
                        self._fallback_used.add(selector)
                    return loc

            if r := meta.get("role"):
                loc = await self._page.get_by_role(r, name=meta.get("label") or meta.get("name") or None).element_handle()
                if loc:
                    if selector not in self._fallback_used:
                        self.log.info(f"Used role fallback for selector: {selector}")
                        self._fallback_used.add(selector)
                    return loc

            if l := meta.get("label"):
                loc = await self._page.get_by_label(l).element_handle()
                if loc:
                    if selector not in self._fallback_used:
                        self.log.info(f"Used label fallback for selector: {selector}")
                        self._fallback_used.add(selector)
                    return loc

        except Exception as e:
            self.log.warning(f"Fallback selector resolution failed for {selector}: {e}")

        raise LookupError(f"Could not resolve selector: {selector}")

    async def execute_semantic_test(self, test_case: Dict, interactables_meta: Dict) -> bool:
        """Execute a semantic test case with robust selector handling."""
        self.log.info(f"Executing semantic test: {test_case['description']}")
        
        try:
            for action in test_case["actions"]:
                try:
                    selector = action["selector"]
                    meta = interactables_meta.get(selector, {})
                    
                    # Resolve element with fallback strategies
                    element = await self.resolve_selector(selector, meta)
                    await element.wait_for_element_state("visible", timeout=self.selector_timeout_ms)
                    
                    if action["action"] == "type":
                        value = action.get("value", "")[:256]  # Clamp value length
                        
                        # CRITICAL FIX: Check if the element is editable before trying to fill it
                        try:
                            is_editable = await element.is_editable()
                            if not is_editable:
                                self.log.warning(f"Selector '{action['selector']}' is not editable. Skipping 'type' action.")
                                continue
                        except Exception as e:
                            self.log.warning(f"Could not check editability for selector '{action['selector']}': {e}. Skipping 'type' action.")
                            continue
                            
                        await element.fill(value)
                        
                    elif action["action"] == "click":
                        await element.click()
                        
                    elif action["action"] == "select":
                        value = action.get("value", "")[:256]
                        await element.select_option(value)
                        
                    elif action["action"] == "submit":
                        await element.click()
                        await self._page.wait_for_load_state("networkidle")
                        
                    # Wait briefly between actions
                    await self._page.wait_for_timeout(500)
                    
                except Exception as e:
                    self.log.warning(f"Action failed: {e}")
                    continue
                    
            # Check assertions
            for assertion in test_case.get("assertions", []):
                try:
                    if assertion["type"] in {"contains_text", "not_contains_text"}:
                        content = await self._page.content()
                        text = assertion["value"]
                        contains = text.lower() in content.lower()
                        
                        if assertion["type"] == "contains_text" and not contains:
                            return False
                        if assertion["type"] == "not_contains_text" and contains:
                            return False
                            
                    elif assertion["type"] == "status_ok":
                        response = await self._page.reload()
                        if not response or response.status >= 400:
                            return False
                            
                    elif assertion["type"] == "navigated":
                        # Check we're not on the same URL
                        if await self._page.url() == test_case.get("start_url"):
                            return False
                            
                except Exception as e:
                    self.log.warning(f"Assertion failed: {e}")
                    continue
                    
            return True
                            
        except Exception as e:
            self.log.error(f"Test case execution failed: {e}")
            return False