from __future__ import annotations
from typing import Protocol, Any, Dict, List
from typing_extensions import TypedDict

class StageResult(TypedDict, total=False):
    name: str
    ok: bool
    findings: List[Dict[str, Any]]
    meta: Dict[str, Any]

class Agent(Protocol):
    name: str
    async def run(self, target: str, context: Dict[str, Any]) -> StageResult: ...
