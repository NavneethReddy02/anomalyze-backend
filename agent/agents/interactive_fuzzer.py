import logging
import json
from typing import List
from pathlib import Path
from pydantic import ValidationError
from agent.adapters.playwright_driver import BrowserDriver
from agent.adapters.ollama_client import OllamaClient
from agent.types import FuzzingResult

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


class SemanticFuzzer:
    def __init__(self):
        self.ollama = OllamaClient()

    async def run(self, target_url: str, driver: BrowserDriver) -> List[FuzzingResult]:
        """
        Implements semantic fuzzing using LLM to generate comprehensive test cases
        for advanced client-side vulnerabilities including XSS, CSTI, Prototype Pollution, and Open Redirects.
        """
        log = logging.getLogger("semantic_fuzzer")
        log.info(f"Starting semantic fuzzing on {target_url}")
        await driver._page.goto(target_url, wait_until="networkidle")

        try:
            # Get the page HTML content
            html_content = await driver._page.content()
            
            # Generate comprehensive test cases using the advanced system prompt
            system_prompt = (
                "You are an expert XSS penetration tester. Your sole task is to create a series of interactive security tests in a specific JSON format. "
                "Analyze the user-provided HTML to find all interesting input fields and create a test case for each.\n\n"
                "Your response MUST be ONLY a valid JSON array, where each element is a `FuzzTestCase` object. "
                "A `FuzzTestCase` has a `description` (string) and `actions` (a list of `PlaywrightAction` objects). "
                "The available actions for `PlaywrightAction` are: 'type', 'click', 'wait_for_selector', 'wait_for_event'.\n\n"
                "Here is a perfect example of the required format:\n"
                "```json\n"
                "[\n"
                "  {\n"
                '    "description": "Test the \'Full Name\' input for a basic image-based XSS.",\n'
                '    "actions": [\n'
                '      { "action": "type", "selector": "input#fullName", "payload": "<img src=x onerror=alert(\'xss1\')>" },\n'
                '      { "action": "wait_for_event", "event": "alert" }\n'
                "    ]\n"
                "  }\n"
                "]\n"
                "```\n\n"
                "If no interesting inputs are found, you MUST return an empty array: `[]`. Do not include any other text or markdown outside of the JSON array."
            )
            
            # Truncate HTML content to avoid timeout issues
            max_html_length = 50000  # 50KB limit
            if len(html_content) > max_html_length:
                html_content = html_content[:max_html_length] + "\n\n[HTML content truncated for performance]"
            
            user_prompt = f"Return ONLY a JSON array of security test cases for these input fields in the HTML:\n\n{html_content}\n\nJSON:"
            
            # Get test cases from LLM
            test_cases_json = await self.ollama.generate_fuzz_test_cases(user_prompt, system_prompt)
            
            log.info(f"LLM Response: {test_cases_json[:200]}...")  # Log first 200 chars
            
            if not test_cases_json:
                log.info("No test cases generated by LLM.")
                return []
            
            # Parse the JSON response
            try:
                # Try to extract JSON from the response if it's embedded in text
                json_start = test_cases_json.find('[')
                json_end = test_cases_json.rfind(']') + 1
                
                if json_start != -1 and json_end != -1:
                    json_str = test_cases_json[json_start:json_end]
                    test_cases_data = json.loads(json_str)
                else:
                    # Try parsing the entire response
                    test_cases_data = json.loads(test_cases_json)
                
                # If we got a single object instead of an array, wrap it
                if isinstance(test_cases_data, dict):
                    test_cases_data = [test_cases_data]
                
                if not isinstance(test_cases_data, list):
                    log.error("LLM response is not a list of test cases")
                    return []
                
                # Validate and convert to FuzzTestCase objects
                from agent.types import FuzzTestCase
                test_cases = []
                for test_case_data in test_cases_data:
                    try:
                        test_case = FuzzTestCase.model_validate(test_case_data)
                        test_cases.append(test_case)
                    except ValidationError as e:
                        log.warning(f"Skipping invalid test case: {e}")
                        continue
                
                if not test_cases:
                    log.info("No valid test cases after validation.")
                    return []
                
                log.info(f"Generated {len(test_cases)} valid test cases")
                
                # Execute the test cases
                confirmed_findings = []
                for i, test_case in enumerate(test_cases):
                    log.info(f"Executing test case {i+1}/{len(test_cases)}: {test_case.description}")
                    
                    try:
                        is_vulnerable = await driver.execute_fuzz_test_case(test_case)
                        
                        if is_vulnerable:
                            log.critical(f"VULNERABILITY CONFIRMED by Semantic Fuzzer at {target_url}")
                            confirmed_findings.append(
                                FuzzingResult(
                                    is_vulnerable=True,
                                    target=target_url,
                                    reason=f"Semantic fuzzing test confirmed vulnerability: {test_case.description}",
                                    poc_actions=test_case.actions,
                                )
                            )
                        else:
                            log.info(f"Test case {i+1} completed, no vulnerability confirmed.")
                            
                    except Exception as e:
                        log.error(f"Error executing test case {i+1}: {e}")
                        continue
                
                if confirmed_findings:
                    log.critical(f"Semantic Fuzzer found {len(confirmed_findings)} vulnerabilities!")
                else:
                    log.info("Semantic fuzzing completed, no vulnerabilities confirmed.")
                
                return confirmed_findings
                
            except json.JSONDecodeError as e:
                log.error(f"Failed to parse JSON from LLM: {e}")
                return []
                
        except Exception as e:
            log.error(f"An unexpected error occurred during semantic fuzzing: {e}")
            return []