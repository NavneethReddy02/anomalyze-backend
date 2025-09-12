from __future__ import annotations
import logging
from typing import Dict, Any
from agent.adapters.zap_client import ZAPClient

log = logging.getLogger("agent.zap")

class ZapAgent:
    name = "zap"

    def __init__(self, zap: ZAPClient):
        self.zap = zap

    async def run(self, target: str, context: Dict[str, Any]):
        if not context.get("zap_ready"):
            return {"name": self.name, "ok": False, "findings": [], "meta": {"skipped": True, "reason": context.get("zap_reason","not_ready")}}
        self.zap.spider(target)
        self.zap.wait_for_passive(timeout=90)
        self.zap.active_scan(target)
        alerts = self.zap.alerts()
        return {"name": self.name, "ok": True, "findings": alerts, "meta": {"count": len(alerts)}}
