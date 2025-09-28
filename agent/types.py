from typing import Literal, Optional, List, Dict, Set
from typing_extensions import TypedDict
from pydantic import BaseModel, Field

__all__ = [
    "AllowedAction",
    "AssertionType",
    "Action",
    "Assertion",
    "TestCase",
    "InteractableElement",
    "FuzzingResult",
    "VerificationResult",  # Back-compat alias
    "PlaywrightAction",    # Back-compat alias
    "validate_semantic_tests",
]

# Core Action Types
AllowedAction = Literal["type", "click", "select", "submit"]
AssertionType = Literal["contains_text", "not_contains_text", "status_ok", "navigated"]

# Schema Definitions
class Action(TypedDict, total=False):
    action: AllowedAction
    selector: str
    value: Optional[str]

class Assertion(TypedDict, total=False):
    type: AssertionType
    target: str  # "page" or valid selector
    value: Optional[str]

class TestCase(TypedDict, total=False):
    description: str
    actions: List[Action]
    assertions: List[Assertion]

class InteractableElement(TypedDict, total=False):
    selector: str
    type: str
    name: Optional[str]
    placeholder: Optional[str]
    label: Optional[str]
    role: Optional[str]

# Back-compat alias for legacy imports in playwright_driver
PlaywrightAction = Action  # alias, do not redefine

class FuzzingResult(BaseModel):
    is_vulnerable: bool = False
    target: str
    reason: str
    test_case: Optional[TestCase] = None
    evidence: Optional[Dict[str, str]] = Field(default_factory=dict)
    status_code: Optional[int] = None
    response_snippet: Optional[str] = None

# Back-compat alias for older modules
VerificationResult = FuzzingResult

def validate_semantic_tests(tests: List[TestCase], allowed_selectors: Set[str]) -> List[str]:
    """Validate test cases against schema and allowed selectors."""
    errors = []
    if not isinstance(tests, list) or not tests:
        return ["Top-level must be a JSON array; do not wrap in { \"FuzzTestCases\": [...] }"]
        
    for i, t in enumerate(tests, 1):
        if not isinstance(t.get("description"), str) or not t.get("description").strip():
            errors.append(f"#{i}: description must be a non-empty string")
            
        acts = t.get("actions", [])
        if not acts:
            errors.append(f"#{i}: actions array must not be empty")
            
        for j, a in enumerate(acts, 1):
            if a.get("action") not in {"type", "click", "select", "submit"}:
                errors.append(f"#{i}.{j}: invalid action type: {a.get('action')}")
            sel = a.get("selector")
            if sel not in allowed_selectors:
                errors.append(f"#{i}.{j}: selector not allowed: {sel}. Allowed: {', '.join(sorted(allowed_selectors))}")
            if a.get("action") == "type":
                val = a.get("value")
                if not isinstance(val, str) or not val.strip():
                    errors.append(f"#{i}.{j}: 'type' requires non-empty 'value'")
            elif a.get("action") == "select":
                opt = a.get("value")  # Note: using 'value' for consistency with Action TypedDict
                if not isinstance(opt, str) or not opt.strip():
                    errors.append(f"#{i}.{j}: 'select' requires non-empty 'value'")
            elif a.get("action") in {"click", "submit"} and "value" in a:
                errors.append(f"#{i}.{j}: 'value' must be omitted for {a.get('action')}")
                
        asrts = t.get("assertions", [])
        if not asrts:
            errors.append(f"#{i}: assertions array must not be empty")
            
        for j, asrt in enumerate(asrts, 1):
            if asrt.get("type") not in {"contains_text", "not_contains_text", "status_ok", "navigated"}:
                errors.append(f"#{i}.assertion{j}: invalid assertion type: {asrt.get('type')}")
            tgt = asrt.get("target")
            if tgt not in {"page"} | allowed_selectors:
                errors.append(f"#{i}.assertion{j}: target not allowed: {tgt}. Allowed: page, {', '.join(sorted(allowed_selectors))}")
            if asrt.get("type") in {"contains_text", "not_contains_text"}:
                val = asrt.get("value")
                if not isinstance(val, str) or not val.strip():
                    errors.append(f"#{i}.assertion{j}: text assertion requires non-empty 'value'")
                
    return errors