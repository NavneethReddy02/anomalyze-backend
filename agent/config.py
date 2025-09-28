from pydantic import BaseModel, HttpUrl
from typing import Optional
import os, yaml
from dotenv import load_dotenv

class Settings(BaseModel):
    """Web-agent configuration settings for unauthenticated security scanning."""
    target_url: HttpUrl
    zap_host: str = "127.0.0.1"
    zap_port: int = 8080
    zap_api_key: str = "devsecret"
    headful: bool = False
    max_depth: int = 2
    max_pages: int = 10
    enforce_same_origin: bool = True
    
    
    # Playwright navigation settings
    playwright_nav_timeout_ms: int = 45000
    playwright_wait_for: str = "domcontentloaded"  # options: domcontentloaded|load|networkidle
    playwright_nav_retries: int = 2
    playwright_retry_backoff_ms: int = 1500
    # Nuclei performance settings
    nuclei_concurrency: int = 50
    nuclei_rate_limit: int = 150
    nuclei_severity: str = "high,critical"  # Comma-separated list
    nuclei_update_templates: bool = True  # Whether to update templates at startup
    DATABASE_URL: str
    DEFECTDOJO_URL: str = "http://localhost:8080"
    DEFECTDOJO_API_KEY: str

def _to_bool(v, default=False):
    if v is None:
        return default
    return str(v).lower() in {"1","true","yes","y","on"}

def load_settings(
    config_path: Optional[str] = None,
    url_override: Optional[HttpUrl] = None,
    headful_override: Optional[bool] = None,
    max_depth_override: Optional[int] = None,
    max_pages_override: Optional[int] = None
) -> Settings:
    load_dotenv()
    data = {}
    if config_path and os.path.exists(config_path):
        with open(config_path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}

    settings_obj = Settings(
        target_url=os.getenv("TARGET_URL", data.get("target_url", url_override or "https://httpbin.org/")),
        zap_host=os.getenv("ZAP_HOST", data.get("zap_host", "127.0.0.1")),
        zap_port=int(os.getenv("ZAP_PORT", data.get("zap_port", 8080))),
        zap_api_key=os.getenv("ZAP_API_KEY", data.get("zap_api_key", "devsecret")),
        headful=_to_bool(os.getenv("HEADFUL", data.get("headful", False)), False),
        max_depth=int(os.getenv("MAX_DEPTH", data.get("max_depth", 2))),
        max_pages=int(os.getenv("MAX_PAGES", data.get("max_pages", 10))),
        enforce_same_origin=_to_bool(os.getenv("ENFORCE_SAME_ORIGIN", data.get("enforce_same_origin", True)), True),
        # Nuclei performance settings
        nuclei_concurrency=int(os.getenv("NUCLEI_CONCURRENCY", data.get("nuclei_concurrency", 50))),
        nuclei_rate_limit=int(os.getenv("NUCLEI_RATE_LIMIT", data.get("nuclei_rate_limit", 150))),
        nuclei_severity=os.getenv("NUCLEI_SEVERITY", data.get("nuclei_severity", "high,critical")),
        nuclei_update_templates=_to_bool(os.getenv("NUCLEI_UPDATE_TEMPLATES", data.get("nuclei_update_templates", True)), True),
        DATABASE_URL=os.getenv("DATABASE_URL", data.get("DATABASE_URL", "postgresql://user:password@localhost/webagent")),
        DEFECTDOJO_URL=os.getenv("DEFECTDOJO_URL", data.get("DEFECTDOJO_URL", "http://localhost:8080")),
        DEFECTDOJO_API_KEY=os.getenv("DEFECTDOJO_API_KEY", data.get("DEFECTDOJO_API_KEY", "")),
    )

    # --- Apply Overrides ---
    if url_override:
        settings_obj.target_url = url_override
    if headful_override is not None:
        settings_obj.headful = headful_override
    if max_depth_override is not None:
        settings_obj.max_depth = max_depth_override
    if max_pages_override is not None:
        settings_obj.max_pages = max_pages_override
    
    # --- Final Debug Print ---
    print(f"--- DEBUG --- \nEffective Settings: {settings_obj.model_dump_json(indent=2)}\n-------------")

    return settings_obj