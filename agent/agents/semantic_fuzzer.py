import logging
import json
import re
import time
from typing import Any, List, Tuple, Dict, Optional, Set
from pathlib import Path

from agent.adapters.ollama_client import OllamaClient
from agent.adapters.playwright_driver import BrowserDriver
from agent.types import (
    Action,
    TestCase,
    InteractableElement,
    FuzzingResult,
    validate_semantic_tests
)

log = logging.getLogger("semantic_fuzzer")

# --- helpers (null-safe string ops) ---
def _lower(s: Optional[str]) -> str:
    return s.lower().strip() if isinstance(s, str) else ""

def _text(s: Optional[str]) -> str:
    return s.strip() if isinstance(s, str) else ""

def _is_emailish(name: str, placeholder: str, label: str) -> bool:
    s = " ".join([name, placeholder, label])
    return ("email" in s) or ("e-mail" in s) or ("mail" in s)

# Build a semantic index of discovered fields so we can remap selectors
def _index_interactables(interactables: List[Dict[str, Any]]) -> Dict[str, str]:
    idx: Dict[str, str] = {}
    for item in interactables or []:
        if not isinstance(item, dict):
            continue
        selector    = _text(item.get("selector"))
        if not selector:
            continue
        name        = _lower(item.get("name"))
        placeholder = _lower(item.get("placeholder"))
        label       = _lower(item.get("label"))
        role        = _lower(item.get("role"))

        # classify
        if _is_emailish(name, placeholder, label):
            idx["email"] = selector
        if "password" in f"{name} {placeholder} {label}":
            idx["password"] = selector
        if any(k in f"{name} {placeholder} {label}" for k in ["user", "username", "login"]):
            idx["username"] = selector
        if role == "button" or selector == 'button[type="submit"]' or any(k in label for k in ["login", "sign in", "submit"]):
            idx["submit"] = selector
    return idx

_NAME_EQUIV = {
    # normalized name/id → semantic key
    r"^input\s*\[\s*name\s*=\s*['\"]?email['\"]?\s*\]$": "email",
    r"^input\s*\[\s*id\s*=\s*['\"]?email['\"]?\s*\]$": "email",
    r"^input\s*\[\s*name\s*=\s*['\"]?(user|username|login)['\"]?\s*\]$": "username",
    r"^input\s*\[\s*id\s*=\s*['\"]?(user|username|login)['\"]?\s*\]$": "username",
    r"^input\s*\[\s*name\s*=\s*['\"]?password['\"]?\s*\]$": "password",
    r"^input\s*\[\s*id\s*=\s*['\"]?password['\"]?\s*\]$": "password",
    r"^button\s*\[\s*type\s*=\s*['\"]?submit['\"]?\s*\]$": "submit",
    r"^#login-button$": "submit",
}

def _semantic_coerce(sel: str, idx: Dict[str, str]) -> str:
    if not isinstance(sel, str):
        return sel
    s = sel.strip()
    if _lower(s) in ("body", "html", "document"):
        return "page"  # normalize assertion target
    for patt, key in _NAME_EQUIV.items():
        if re.match(patt, s, flags=re.IGNORECASE):
            return idx.get(key, sel)
    return sel

def _normalize_test_case(tc: Dict[str, Any], alias_map: Dict[str, str], idx: Dict[str, str]) -> Dict[str, Any]:
    # Actions
    for a in tc.get("actions", []) or []:
        if isinstance(a, dict) and "selector" in a:
            sel = a.get("selector")
            # alias first, then semantic coercion
            sel = alias_map.get(sel, sel)
            sel = _semantic_coerce(sel, idx)
            a["selector"] = sel

            # synthesize values if missing (helps LLM retries succeed)
            if a.get("action") == "type":
                val = a.get("value")
                if not isinstance(val, str) or not val.strip():
                    low = _lower(sel)
                    if "password" in low:
                        a["value"] = "P@ssw0rd!123"
                    elif "email" in low:
                        a["value"] = "fuzzer@example.com"
                    elif "username" in low or "john doe" in low:
                        a["value"] = "fuzzer_user"
                    else:
                        a["value"] = "test"

    # Assertions
    for asrt in tc.get("assertions", []) or []:
        if isinstance(asrt, dict) and "target" in asrt:
            tgt = asrt.get("target")
            tgt = alias_map.get(tgt, tgt)
            tgt = _semantic_coerce(tgt, idx)
            asrt["target"] = tgt
    return tc

ARRAY_START = "["
ARRAY_END = "]"
MAX_LLM_TEXT_SIZE = 32 * 1024  # 32 KB limit for LLM output

def _extract_top_level_json_array(text: str) -> Optional[str]:
    """
    Attempt to extract the first top-level JSON array from free-form text.
    Returns the substring of the array if found, else None.
    """
    start = text.find(ARRAY_START)
    if start == -1:
        return None
    depth = 0
    for i in range(start, len(text)):
        ch = text[i]
        if ch == ARRAY_START:
            depth += 1
        elif ch == ARRAY_END:
            depth -= 1
            if depth == 0:
                return text[start:i+1]
    return None

def _parse_tests_or_normalize(raw: str) -> Tuple[Optional[List[Dict[str, Any]]], str]:
    """
    Parse LLM output into a JSON array of test cases.
    - Accepts a pure JSON array.
    - Accepts objects that contain a top-level key with the array: e.g. {"FuzzTestCases":[...]}.
    - As a last resort, tries to extract the first top-level array substring.
    Returns (tests, note) where note is a short normalization log message or "".
    """
    # Hard limit on input size
    if len(raw) > MAX_LLM_TEXT_SIZE:
        log.warning(f"semantic_fuzzer | Truncating oversized LLM output ({len(raw)} bytes) to {MAX_LLM_TEXT_SIZE} bytes.")
        raw = raw[:MAX_LLM_TEXT_SIZE]

    note = ""
    try:
        data = json.loads(raw)
        if isinstance(data, list):
            return data, note
        if isinstance(data, dict):
            # common accidental wrappers
            for k in ("FuzzTestCases", "fuzz_tests", "tests", "test_cases", "cases", "testCases"):
                if k in data and isinstance(data[k], list):
                    note = f"semantic_fuzzer | Normalized array from wrapper key '{k}'."
                    return data[k], note
            # If dict but no known key, fall through to array extraction
    except Exception:
        pass

    # Try extracting a top-level array from the text
    arr = _extract_top_level_json_array(raw)
    if arr is not None:
        try:
            data = json.loads(arr)
            if isinstance(data, list):
                note = "semantic_fuzzer | Extracted top-level JSON array from free-form output."
                return data, note
        except Exception:
            pass

    return None, ""

def _build_alias_map(interactables: List[Dict[str, Any]]) -> Dict[str, str]:
    """
    Build a mapping from common, LLM-invented aliases (like '#username', '#email', '#password',
    '#login-button') to canonical, allowed CSS selectors discovered on the page.
    Never raises; returns {} on unexpected shapes.
    """
    alias_map: Dict[str, str] = {}

    try:
        # Prefer most specific canonical selectors we actually collected
        submit_selector = None

        for item in interactables or []:
            if not isinstance(item, dict):
                continue

            selector = _text(item.get("selector"))
            if not selector:
                continue

            # Handle all attributes safely
            raw_name = item.get("name")
            el_name = (raw_name or "").strip()
            raw_ph = item.get("placeholder")
            placeholder = (raw_ph or "").lower()
            raw_id = item.get("id")
            el_id = (raw_id or "").strip()
            raw_label = item.get("label")
            label = (raw_label or "").lower()
            raw_role = item.get("role")
            role = (raw_role or "").lower()

            # Build canonical selectors
            if el_id:
                alias_map[f"#{el_id}"] = selector
                alias_map[f'input[id="{el_id}"]'] = selector
                alias_map[f'button[id="{el_id}"]'] = selector

            if el_name:
                alias_map[f'input[name="{el_name}"]'] = selector
                alias_map[f'button[name="{el_name}"]'] = selector

            if raw_ph:
                alias_map[f'input[placeholder="{raw_ph}"]'] = selector

            # Submit button?
            if selector == 'button[type="submit"]' or (role == "button" and any(k in label for k in ["login", "sign in", "submit"])):
                submit_selector = selector
                if el_id:
                    alias_map[f"button#{el_id}"] = selector

            # Username-ish
            if any(k in f"{el_name} {placeholder} {label}" for k in ["user", "username", "login"]):
                alias_map["#username"] = selector
                if el_id:
                    alias_map[f"#{el_id}"] = selector

            # Email-ish
            if _is_emailish(el_name, placeholder, label):
                alias_map["#email"] = selector
                if el_id:
                    alias_map[f"#{el_id}"] = selector

            # Password-ish
            if "password" in f"{el_name} {placeholder} {label}":
                alias_map["#password"] = selector
                if el_id:
                    alias_map[f"#{el_id}"] = selector

        if submit_selector:
            alias_map["#login-button"] = submit_selector
            alias_map["#submit"] = submit_selector
            alias_map['button[type="submit"]'] = submit_selector

    except Exception:
        # Never let alias map building kill the fuzzing flow
        return {}

    return alias_map


def _build_enhanced_semantic_prompt(url: str, interactables: List[Dict[str, Optional[str]]]) -> Tuple[str, List[str]]:
    """
    Builds an advanced LLM prompt with a security researcher persona, rich context,
    and strict instructions for generating high-quality security test cases.
    """
    allowed_selectors = []
    element_context = []
    for el in interactables:
        selector = el.get("selector")
        if not selector:
            continue
        allowed_selectors.append(selector)
        # Create a concise description of the element for the LLM
        desc = {
            "selector": selector,
            "name": el.get("name"),
            "label": el.get("label"),
            "placeholder": el.get("placeholder"),
            "role": el.get("role")
        }
        # Filter out null/empty values for a cleaner prompt
        element_context.append({k: v for k, v in desc.items() if v})

    # Convert context to a compact JSON string for the prompt
    element_context_str = json.dumps(element_context, indent=2)

    prompt = f"""
SYSTEM:
You are a senior penetration tester and bug bounty hunter. Your mission is to devise creative and effective security fuzzing test cases based on the interactable elements of a web page. Your goal is to find vulnerabilities that automated scanners might miss. Think like an attacker.

USER:
I am analyzing the web page at `{url}`. Here is a JSON representation of the interactable elements I have discovered:

```json
{element_context_str}
Your Task:
Generate a JSON array of 3 to 5 diverse security test cases targeting vulnerabilities like Cross-Site Scripting (XSS), SQL Injection (SQLi), Template Injection, and other input validation flaws.

Strict Rules & Guidelines:

JSON Array ONLY: Your entire output must be a single, valid JSON array [...]. Do not include any explanations, markdown, or text before or after the array.

USE ALLOWED SELECTORS: In all actions, you MUST use selectors from this exact list: {sorted(list(set(allowed_selectors)))}. Do not invent, guess, or modify selectors. This is critical.

LOGICAL ACTIONS: Create a realistic sequence of actions. For a form, this is typically type -> type -> submit or click.

CREATIVE PAYLOADS: Use a variety of malicious payloads. For XSS, try different event handlers (e.g., onmouseover, onerror), encodings, and polyglot payloads. For SQLi, try boolean-based and time-based techniques.

SMART ASSERTIONS: The assertions must logically check for the result of the attack.

For a reflected XSS, assert that the page's HTML contains_text with the payload itself.

For a login bypass using SQLi, assert that the page contains_text with "Welcome", "Dashboard", or "Logout".

For an error-based vulnerability, assert that the page contains_text with a database error message (e.g., "syntax error", "ODBC", "unclosed quotation mark").

Output Schema:

description: (string) A brief, clear description of the attack vector being tested.

actions: (array) A list of action objects. Each object is {{"action": "type" | "click" | "submit", "selector": "[from allowed list]", "value": "[payload string]"}}. The "submit" action does not require a value.

assertions: (array) A list of assertion objects. Each object is {{"type": "contains_text" | "not_contains_text", "target": "page", "value": "[expected text]"}}.

Now, generate ONLY the JSON array of test cases.
"""
    return prompt, allowed_selectors

async def generate_semantic_tests_with_retries(
    ollama_client: OllamaClient,
    prompt: str,
    allowed_selectors: List[str],
    max_attempts: int = 3,
    temperature: float = 0.1,
) -> Optional[List[Dict[str, Any]]]:
    """
    Try up to max_attempts to get a valid JSON array conforming to our schema & selector allowlist.
    Returns the validated tests or None if we abort.
    """
    allowed_set = set(allowed_selectors)
    augmented_prompt = prompt  # we'll append corrective feedback if needed

    for attempt in range(1, max_attempts + 1):
        raw = await ollama_client.generate_fuzz_test_cases(augmented_prompt, "")
        
        # Debug: Log the raw LLM output
        log.info(f"Raw LLM output (attempt {attempt}): {raw[:500]}...")

        tests, normalize_note = _parse_tests_or_normalize(raw)
        if normalize_note:
            log.info(normalize_note)

        if tests is None:
            log.error(f"semantic_fuzzer | JSON parse failed (attempt {attempt}/{max_attempts}).")
            # Strengthen instruction and retry
            correction = (
                "\nYour previous reply was not a valid JSON array. "
                "Return ONLY a JSON array per the schema. "
                f"Use ONLY these selectors: {sorted(list(allowed_set))}."
            )
            augmented_prompt = prompt + correction
            if attempt == max_attempts:
                log.info("semantic_fuzzer | Aborting: invalid JSON after retries.")
                return None
            continue

        # Validate schema & selectors
        errors = validate_semantic_tests(tests, allowed_set)
        if errors:
            log.error(f"semantic_fuzzer | Validation failed (attempt {attempt}/{max_attempts}): {errors}")
            # Feedback with explicit allowed list
            correction = (
                "\nThe previous JSON violated the schema or used disallowed selectors.\n"
                "Fix the issues listed below and return ONLY a JSON array:\n- "
                + "\n- ".join(errors)
                + "\nAllowed selectors: " + ", ".join(sorted(list(allowed_set)))
            )
            augmented_prompt = prompt + correction
            if attempt == max_attempts:
                log.info("semantic_fuzzer | Aborting: invalid tests after retries.")
                return None
            continue

        # Success
        # Final strict validation: normalize and filter to allowed selectors only
        normalized_tests = []
        for tc in tests:
            if not isinstance(tc, dict):
                continue
            # Drop actions/assertions using disallowed selectors
            tc["actions"] = [
                a for a in tc.get("actions", [])
                if isinstance(a, dict) and a.get("selector") in allowed_set
            ]
            tc["assertions"] = [
                a for a in tc.get("assertions", [])
                if isinstance(a, dict)
            ]
            if tc.get("actions"):
                normalized_tests.append(tc)

        if not normalized_tests:
            log.error("semantic_fuzzer | All test cases invalid after normalization.")
            return None

        return normalized_tests

    return None

class SemanticFuzzer:
    def __init__(self, driver: BrowserDriver, config: Optional[Dict] = None):
        self.driver = driver
        self.ollama = OllamaClient()
        self.config = config or {}
        self.max_retries = self.config.get("semantic.max_retries", 2)
        self.llm_temperature = self.config.get("semantic.llm_temperature", 0.1)
        
    async def run(self, target_url: str, driver: BrowserDriver) -> List[FuzzingResult]:
        """Execute semantic fuzzing workflow with robust validation."""
        log.info(f"Starting semantic fuzzing on {target_url}")
        
        try:
            # Extract interactable elements using the driver's method
            interactables = await driver.list_interactables()
            if not interactables:
                log.info("No interactables found (page not ready or empty). Skipping semantic fuzzing.")
                return []
                
            log.info(f"Found {len(interactables)} interactable elements")
            
            # Build prompt and generate test cases using the new enhanced function
            prompt, allowed_selectors = _build_enhanced_semantic_prompt(target_url, interactables)
            
            # Build alias map and semantic index for selector normalization
            try:
                alias_map = _build_alias_map(interactables)
                sem_index = _index_interactables(interactables)
            except Exception as e:
                log.warning("semantic_fuzzer | alias-map/index build failed: %s", e)
                alias_map = {}
                sem_index = {}
            
            generated_tests = await generate_semantic_tests_with_retries(
                self.ollama,
                prompt,
                allowed_selectors,
                max_attempts=self.max_retries + 1,
                temperature=self.llm_temperature
            )
            
            # Normalize first so invented IDs and semantic equivalents get corrected
            if generated_tests:
                test_cases = [_normalize_test_case(tc, alias_map, sem_index) for tc in generated_tests]
            else:
                test_cases = None
            
            if not test_cases:
                log.info("semantic_fuzzer | No valid tests after retries; skipping execution.")
                return []
                
            log.info(f"Generated {len(test_cases)} valid test cases")
            
            # Execute test cases
            results: List[FuzzingResult] = []
            for i, test_case in enumerate(test_cases, 1):
                log.info(f"Executing test case {i}/{len(test_cases)}: {test_case['description']}")
                
                try:
                    start_time = time.time()
                    exec_outcome = await driver.execute_semantic_test(
                        test_case,
                        interactables_meta={i["selector"]: i for i in interactables}
                    )
                    duration = time.time() - start_time
                    
                    log.info(f"Test case {i} completed in {duration:.1f}s")
                    
                    # exec_outcome is currently a bool, but we'll prepare for future enhancement
                    if exec_outcome:
                        log.critical(f"VULNERABILITY CONFIRMED by test case {i}")
                        results.append(
                            FuzzingResult(
                                is_vulnerable=True,
                                target=target_url,
                                reason=f"Semantic fuzzing vulnerability: {test_case['description']}",
                                test_case=test_case,
                                evidence={"test_case": test_case["description"]},
                                status_code=None,  # Future: get from driver response
                                response_snippet=None  # Future: get from driver response
                            )
                        )
                        
                except Exception as e:
                    log.error(f"semantic_fuzzer | Error executing test case {i}: {e}", exc_info=True)
                    continue
                    
            log.info("semantic_fuzzer | Semantic fuzzing completed.")
            return results
            
        except Exception as e:
            log.error(f"semantic_fuzzer | An unexpected error occurred during semantic fuzzing: {e}", exc_info=True)
            return []