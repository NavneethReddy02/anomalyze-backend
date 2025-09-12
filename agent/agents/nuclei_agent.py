from __future__ import annotations
import logging
from typing import Dict, Any
from agent.adapters.nuclei_runner import NucleiRunner

log = logging.getLogger("agent.nuclei")

class NucleiAgent:
    name = "nuclei"

    def __init__(self, runner: NucleiRunner, templates_dir: str = "templates"):
        self.runner = runner
        self.templates_dir = templates_dir

    async def run(self, target: str, context: Dict[str, Any]):
        results = self.runner.run(target, templates_dir=self.templates_dir)
        return {"name": self.name, "ok": True, "findings": results, "meta": {"count": len(results)}}
