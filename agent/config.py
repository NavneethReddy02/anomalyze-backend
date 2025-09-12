from pydantic import BaseModel, HttpUrl
from typing import Optional
import os, yaml
from dotenv import load_dotenv

class Settings(BaseModel):
    target_url: HttpUrl
    zap_host: str = "127.0.0.1"
    zap_port: int = 8080
    zap_api_key: str = "devsecret"
    headful: bool = False
    max_depth: int = 2
    max_pages: int = 10
    enforce_same_origin: bool = True
    app_username: Optional[str] = None
    app_password: Optional[str] = None
    # Multi-user access control testing credentials
    app_user_a_username: Optional[str] = None
    app_user_a_password: Optional[str] = None
    app_user_b_username: Optional[str] = None
    app_user_b_password: Optional[str] = None
    app_login_user_selector: str = 'input[name="username"]'  # Default value
    app_login_pass_selector: str = 'input[name="password"]'
    app_login_submit_selector: str = 'button[type="submit"]'
    app_login_success_regex: str = '(?i)logout'
    # Nuclei performance settings
    nuclei_concurrency: int = 50
    nuclei_rate_limit: int = 150
    nuclei_severity: str = "high,critical"  # Comma-separated list
    DATABASE_URL: str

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
        target_url=os.getenv("TARGET_URL", data.get("target_url", "https://httpbin.org/")),
        zap_host=os.getenv("ZAP_HOST", data.get("zap_host", "127.0.0.1")),
        zap_port=int(os.getenv("ZAP_PORT", data.get("zap_port", 8080))),
        zap_api_key=os.getenv("ZAP_API_KEY", data.get("zap_api_key", "devsecret")),
        headful=_to_bool(os.getenv("HEADFUL", data.get("headful", False)), False),
        max_depth=int(os.getenv("MAX_DEPTH", data.get("max_depth", 2))),
        max_pages=int(os.getenv("MAX_PAGES", data.get("max_pages", 10))),
        enforce_same_origin=_to_bool(os.getenv("ENFORCE_SAME_ORIGIN", data.get("enforce_same_origin", True)), True),
        app_username=os.getenv("APP_USERNAME", data.get("app_username")),
        app_password=os.getenv("APP_PASSWORD", data.get("app_password")),
        # Multi-user access control testing credentials
        app_user_a_username=os.getenv("APP_USER_A_USERNAME", data.get("app_user_a_username")),
        app_user_a_password=os.getenv("APP_USER_A_PASSWORD", data.get("app_user_a_password")),
        app_user_b_username=os.getenv("APP_USER_B_USERNAME", data.get("app_user_b_username")),
        app_user_b_password=os.getenv("APP_USER_B_PASSWORD", data.get("app_user_b_password")),
        app_login_user_selector=os.getenv("APP_LOGIN_USER_SELECTOR", data.get("app_login_user_selector", 'input[name="username"]')),
        app_login_pass_selector=os.getenv("APP_LOGIN_PASS_SELECTOR", data.get("app_login_pass_selector", 'input[name="password"]')),
        app_login_submit_selector=os.getenv("APP_LOGIN_SUBMIT_SELECTOR", data.get("app_login_submit_selector", 'button[type="submit"]')),
        app_login_success_regex=os.getenv("APP_LOGIN_SUCCESS_REGEX", data.get("app_login_success_regex", '(?i)logout')),
        # Nuclei performance settings
        nuclei_concurrency=int(os.getenv("NUCLEI_CONCURRENCY", data.get("nuclei_concurrency", 50))),
        nuclei_rate_limit=int(os.getenv("NUCLEI_RATE_LIMIT", data.get("nuclei_rate_limit", 150))),
        nuclei_severity=os.getenv("NUCLEI_SEVERITY", data.get("nuclei_severity", "high,critical")),
        DATABASE_URL=os.getenv("DATABASE_URL", data.get("DATABASE_URL", "postgresql://user:password@localhost/webagent")),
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