import asyncio, logging
import socket
import typer
from typing import Optional
from pydantic import HttpUrl
from rich import print
from rich.console import Console
from rich.panel import Panel
from rich.text import Text
from agent.logger import setup_logging
from agent.config import load_settings
from agent.adapters.zap_client import ZAPClient
from agent.database import Base, engine
from agent import models

console = Console()
app = typer.Typer()

@app.callback()
def callback():
    """
    Web security testing spine with browser automation, ZAP, and Nuclei.
    """
    pass

@app.command()
def scan(
    url: Optional[str] = typer.Argument(None, help="The target URL to scan. Overrides TARGET_URL in .env file."),
    config: str = typer.Option(None, help="Optional YAML config path."),
    headful: bool = typer.Option(None, help="Run the browser in headful mode."),
    max_depth: int = typer.Option(None, help="Max crawl depth."),
    max_pages: int = typer.Option(None, help="Max pages to crawl.")
):
    """
    Runs a comprehensive security scan against a target URL.
    """
    setup_logging()
    logger = logging.getLogger(__name__)

    # Load settings, applying the command-line override only if 'url' is provided
    url_to_load = HttpUrl(url) if url else None
    s = load_settings(config, url_override=url_to_load, headful_override=headful, max_depth_override=max_depth, max_pages_override=max_pages)

    # Log the final, effective settings once
    logger.info("Starting scan with effective settings:")
    logger.info(s.model_dump_json(indent=2))

    from agent.orchestrator import Orchestrator
    orch = Orchestrator(s)
    asyncio.run(orch.run())

@app.command()
def doctor():
    """
    Check ZAP connectivity and provide troubleshooting tips.
    """
    setup_logging()
    log = logging.getLogger(__name__)

    def check_port_in_use(host: str, port: int) -> bool:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            try:
                sock.bind((host, port))
                return False
            except socket.error:
                return True

    def test_zap_connection(host: str, port: int) -> tuple[bool, str, bool]:
        """Test ZAP connection without loading settings - use exact host/port.
        Returns (success, message, is_port_conflict)"""
        import requests
        url = f"http://{host}:{port}/JSON/core/view/version/?apikey=devsecret"
        try:
            # Direct request (no proxy) with short timeout
            r = requests.get(url, timeout=5, proxies={"http": None, "https": None})
            if r.ok:
                return True, r.json().get("version", "unknown"), False
            if r.status_code == 404:
                return False, "HTTP 404", True
            return False, f"HTTP {r.status_code}", False
        except requests.exceptions.ConnectionError as e:
            if "Connection refused" in str(e):
                return False, "Connection refused", False
            return False, str(e), False
        except requests.exceptions.RequestException as e:
            return False, str(e), False

    # Header
    console.print("\n[bold]🔍 ZAP Connection Doctor[/bold]\n")

    # Check if port is in use
    port_in_use = check_port_in_use("127.0.0.1", 8080)  # Always check default port
    if port_in_use:
        console.print("[yellow]⚠️  Port 8080 is in use[/yellow]")
    else:
        console.print("[green]✓ Port 8080 is available[/green]")

    # Test localhost
    console.print(f"\n[bold]Testing 127.0.0.1:8080...[/bold]")
    ok, info, is_port_conflict = test_zap_connection("127.0.0.1", 8080)
    if ok:
        console.print(f"[green]✓ ZAP is reachable! ({info})[/green]")
    else:
        console.print(f"[yellow]⚠️  Could not reach ZAP: {info}[/yellow]")
        
        if is_port_conflict:
            console.print("\n[bold yellow]Port Conflict Detected![/bold yellow]")
            console.print("[green]✓ Successfully connected to port 8080, but the service is NOT ZAP![/green]")
            console.print("\nThis almost always means you have another program using this port (a 'port conflict').")
            console.print("To fix this, find and stop the conflicting program.\n")

    # Tips panel
    tips = Text.from_markup("""
[bold]Troubleshooting Tips:[/bold]

1. Ensure ZAP is running:
   docker compose up -d zap

2. Check your .env settings:
   ZAP_HOST=127.0.0.1
   ZAP_PORT=8080

3. Check firewall allows Docker <-> Host traffic
   - Allow inbound connections to port 8080
   - Allow Docker for Windows

4. Verify ZAP API is responding:
   http://127.0.0.1:8080/JSON/core/view/version/

5. If port 8080 is in use:
   - Stop any other services using port 8080
   - Or update both .env and docker-compose.yml to use a different port

[bold]How to Fix Port Conflicts (Windows/PowerShell):[/bold]

1. Find the conflicting process:
   netstat -aon | findstr ":8080"
   (Look for the process ID in the last column)

2. Stop the process:
   taskkill /PID <PID> /F
   (Replace <PID> with the number from step 1)
    """)

    console.print(Panel(tips, title="🔧 Help", border_style="blue"))

@app.command()
def init_db():
    """
    Creates all the necessary database tables based on the SQLAlchemy models.
    """
    print("Creating database tables...")
    # The import of models is necessary so that Base.metadata knows about them
    Base.metadata.create_all(bind=engine)
    print("Database tables created successfully.")

if __name__ == "__main__":
    app()