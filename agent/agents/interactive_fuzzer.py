import logging
import json
import re
from typing import List
from pathlib import Path
from pydantic import ValidationError
from agent.adapters.playwright_driver import BrowserDriver
from agent.adapters.ollama_client import OllamaClient
from agent.types import FuzzingResult
from playwright.async_api import Page
from agent.types import TestCase

log = logging.getLogger("vision_fuzzer")

class VisionFuzzer:
    def __init__(self):
        self.ollama = OllamaClient()

    async def run(self, target_url: str, driver: BrowserDriver) -> List[FuzzingResult]:
        """
        Implements the two-stage "See" and "Do" cognitive loop using LLaVA vision model.
        
        Stage 1 (See): Take screenshot and detect interactable elements
        Stage 2 (Do): Generate and execute coordinate-based test plan
        """
        log.info(f"Starting vision-based fuzzing on {target_url}")
        await driver._page.goto(target_url, wait_until="networkidle")

        try:
            # Stage 1: "See" - Capture screenshot and detect elements
            screenshot_path = Path(f"logs/vision_screenshot_{target_url.replace('https://', '').replace('/', '_')}.png")
            await driver._page.screenshot(path=screenshot_path)
            log.info(f"Screenshot captured: {screenshot_path}")

            # Detect interactable elements using LLaVA
            elements = await self.ollama.detect_interactable_elements(screenshot_path)
            if not elements:
                log.info("No interactable elements detected by LLaVA.")
                return []

            log.info(f"LLaVA detected {len(elements)} interactable elements")

            # Stage 2: "Do" - Generate visual test plan
            visual_actions = await self.ollama.generate_visual_test_plan(screenshot_path, elements)
            if not visual_actions:
                log.info("LLaVA did not generate any visual test actions.")
                return []

            log.info(f"LLaVA generated {len(visual_actions)} visual test actions")

            # Execute the visual test plan
            confirmed_findings = []
            is_vulnerable = await driver.execute_visual_fuzz(visual_actions)
            
            if is_vulnerable:
                log.critical(f"VULNERABILITY CONFIRMED by Vision Fuzzer at {target_url}")
                confirmed_findings.append(
                    FuzzingResult(
                        is_vulnerable=True,
                        target=target_url,
                        reason="Vision-based XSS test confirmed vulnerability",
                        poc_actions=visual_actions,
                    )
                )
            else:
                log.info("Vision fuzzing completed, no vulnerabilities confirmed.")

            return confirmed_findings

        except Exception as e:
            log.error(f"An unexpected error occurred during vision fuzzing: {e}")
            return []

    async def scan(self, page: Page):
        """Robust semantic fuzzing with retry logic for LLM validation."""
        log.info(f"Starting semantic fuzzing on {page.url}")
        
        try:
            # Step 1: Discover all valid, interactable elements and their selectors
            selectors = 'button, input:not([type="hidden"]), textarea, a[href]'
            elements = await page.query_selector_all(selectors)
            
            allowed_selectors = []
            for element in elements:
                # Create a list of potential selectors for each element
                element_id = await element.get_attribute("id")
                if element_id:
                    allowed_selectors.append(f"#{element_id}")
                name = await element.get_attribute("name")
                if name:
                    allowed_selectors.append(f"[name='{name}']")
                placeholder = await element.get_attribute("placeholder")
                if placeholder:
                    allowed_selectors.append(f"[placeholder='{placeholder}']")
                type_attr = await element.get_attribute("type")
                if type_attr:
                    allowed_selectors.append(f"[type='{type_attr}']")
            
            allowed_selectors = sorted(list(set(allowed_selectors)))  # Remove duplicates

            if not allowed_selectors:
                log.info("No interactable elements with usable selectors found for semantic fuzzing.")
                return

            # Step 2: Build a highly constrained prompt for the LLM
            element_context = "\n".join(allowed_selectors)
            prompt = (
                f"You are a security testing assistant. Analyze the interactable elements provided and generate a JSON array of security test cases.\n"
                f"Allowed Selectors:\n```\n{element_context}\n```\n\n"
                f"You MUST use selectors from the 'Allowed Selectors' list. Do not invent new selectors. "
                f"Each action object MUST have an 'action' key with one of these exact string values: 'type', 'click'. "
                f"Respond with ONLY the raw JSON array, without any conversational text or markdown formatting."
            )
            
            # Step 3: Call LLM and parse the response (with robust parsing)
            llm_response = await self.ollama.generate_fuzz_test_cases(prompt, "")
            
            test_cases = []
            for attempt in range(3):  # Allow up to 3 retries
                try:
                    # Resilient JSON parsing
                    json_match = re.search(r"```json\n(.*?)\n```", llm_response, re.DOTALL)
                    json_text = json_match.group(1) if json_match else llm_response
                    json_start = json_text.find('[')
                    json_end = json_text.rfind(']') + 1
                    if json_start != -1:
                        json_text = json_text[json_start:json_end]

                    test_cases_data = json.loads(json_text)
                    
                    # Validation Step
                    valid_test_cases = []
                    validation_errors = []
                    for i, case_data in enumerate(test_cases_data):
                        try:
                            # Validate the test case structure
                            if not isinstance(case_data, dict):
                                raise ValueError("Test case must be a dictionary")
                            
                            # Check required fields
                            if not case_data.get("description"):
                                raise ValueError("Test case must have a description")
                            if not case_data.get("actions"):
                                raise ValueError("Test case must have actions")
                            
                            # Check if all selectors are in the allowed list
                            for action in case_data.get("actions", []):
                                if action.get("selector") and action.get("selector") not in allowed_selectors:
                                    raise ValueError(f"selector not allowed: {action.get('selector')}")
                            
                            valid_test_cases.append(case_data)
                        except (ValidationError, ValueError) as e:
                            validation_errors.append(f"#{i+1}: {e}")

                    if not validation_errors:
                        test_cases = valid_test_cases
                        log.info(f"LLM generated {len(test_cases)} valid test cases.")
                        break  # Exit the retry loop on success
                    else:
                        error_str = ". ".join(validation_errors)
                        log.warning(f"Validation failed (attempt {attempt + 1}/3): [{error_str}]. Allowed: {', '.join(allowed_selectors)}")
                
                except json.JSONDecodeError as e:
                    log.error(f"Failed to parse JSON from LLM (attempt {attempt + 1}/3): {e}")

            if not test_cases:
                 log.error("LLM failed to generate valid test cases after 3 attempts.")
                 return

            # Execute test cases
            for i, test_case in enumerate(test_cases, 1):
                log.info(f"Executing test case {i}/{len(test_cases)}: {test_case.get('description', 'Unknown')}")
                try:
                    # Execute the test case using the page
                    for action in test_case.get("actions", []):
                        action_type = action.get("action")
                        selector = action.get("selector")
                        value = action.get("value", "")
                        
                        if action_type == "type":
                            # CRITICAL FIX: Check if the element is editable before trying to fill it
                            element = page.locator(selector)
                            try:
                                is_editable = await element.is_editable()
                                if not is_editable:
                                    log.warning(f"Selector '{selector}' is not editable. Skipping 'type' action.")
                                    continue
                            except Exception as e:
                                log.warning(f"Could not check editability for selector '{selector}': {e}. Skipping 'type' action.")
                                continue
                            await element.fill(value or "test")
                        elif action_type == "click":
                            await page.click(selector)
                        elif action_type == "wait_for_selector":
                            await page.wait_for_selector(selector, timeout=5000)
                        elif action_type == "wait_for_event":
                            if action.get("event") == "alert":
                                try:
                                    timeout = action.get("timeout", 5000)
                                    await page.wait_for_event("dialog", timeout=timeout / 1000.0)
                                    log.critical(f"VULNERABILITY CONFIRMED: Alert dialog appeared during test case {i}")
                                    return True
                                except Exception:
                                    pass
                except Exception as e:
                    log.warning(f"Could not execute action '{action_type}' on selector '{selector}': {e}")
                    continue

        except Exception as e:
            log.error(f"An unexpected error occurred during semantic fuzzing: {e}", exc_info=True)


from agent.agents.semantic_fuzzer import SemanticFuzzer
from agent.types import FuzzingResult
from typing import List

class LegacySemanticFuzzer:
    """Deprecated: Use SemanticFuzzer from semantic_fuzzer.py instead."""
    def __init__(self, driver: BrowserDriver):
        self.fuzzer = SemanticFuzzer(driver)

    async def run(self, target_url: str, driver: BrowserDriver) -> List[FuzzingResult]:
        """Deprecated: Delegates to the new SemanticFuzzer implementation."""
        log.warning("LegacySemanticFuzzer is deprecated. Use SemanticFuzzer from semantic_fuzzer.py instead.")
        return await self.fuzzer.run(target_url)