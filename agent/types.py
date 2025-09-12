from typing import Literal, Optional, List
from pydantic import BaseModel, Field

ActionType = Literal[
    "BROWSER_CRAWL",
    "SPIDER",
    "PASSIVE_WAIT",
    "ACTIVE_SCAN",
    "RUN_NUCLEI",
    "VERIFY_SQLI",
    "RUN_XSS_AGENT",
    "LOGIN",
    "INTERACTIVE_FUZZ",
    "FINISH"
]

VerificationResult = Literal["CONFIRMED", "FALSE_POSITIVE", "ERROR"]

class PlaywrightAction(BaseModel):
    action: Literal["type", "click", "wait_for_selector", "wait_for_event"]
    selector: Optional[str] = None
    payload: Optional[str] = None
    event: Optional[str] = None
    timeout: int = 5000

class FuzzTestCase(BaseModel):
    description: str
    actions: List[PlaywrightAction]

class FuzzingResult(BaseModel):
    is_vulnerable: bool = False
    target: str
    reason: str
    poc_actions: List[PlaywrightAction] = Field(default_factory=list)