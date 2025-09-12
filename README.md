# ZAP + Playwright + Nuclei Agent

## Quick start
1) Copy `.env.example` to `.env` and adjust values.
2) Start ZAP daemon:
   ```bash
   docker compose up -d zap


Install Python deps + browsers:

python -m venv .venv && . .venv/Scripts/activate  # on Windows
pip install -r requirements.txt
playwright install chromium


## Run

```bash
# Scan with URL (overrides TARGET_URL from .env)
python main.py scan https://httpbin.org/

# Use TARGET_URL from .env
python main.py scan

# With overrides
python main.py scan https://example.com --headful true --max-depth 1 --max-pages 5

# Check ZAP connectivity & get help
python main.py doctor
```

## Troubleshooting

### ZAP Connectivity

Run the doctor command for a full diagnosis:
```bash
python main.py doctor
```

Common issues:

1. **Port Conflict**: If port 8080 is in use:
   - Change `ZAP_PORT=8090` in `.env`
   - Update `ports: ["8090:8080"]` in `docker-compose.yml`

2. **Windows/WSL**: If localhost fails:
   - Add `ZAP_HOST=host.docker.internal` to `.env`
   - Ensure Docker Desktop settings allow host access

3. **Firewall**: Check Windows Defender:
   - Allow Docker for Windows
   - Allow Python/Playwright
   - Open required ports (8080/8090)

4. **Docker**: Verify ZAP is running:
   ```bash
   docker compose ps
   docker compose logs zap
   ```

Note: When ZAP is available, it is used for scanning. When not reachable, the system continues without it (browser crawls directly, Nuclei still runs).

---

## Quick local test

```powershell
# 1) No positional -> uses .env
python main.py scan

# 2) Positional URL override
python main.py scan https://httpbin.org/

# 3) With flags
python main.py scan https://example.com --headful true --max-depth 1 --max-pages 3
```

Set HEADFUL=true in .env to open a visible browser window.

Reports land in reports/. Logs in logs/.

Design

Preflight ZAP without proxies; only enable Playwright proxy if ZAP is reachable.

Prevent self-proxy loop: ZAP API calls are never proxied through ZAP.

Same-origin crawl by default (ENFORCE_SAME_ORIGIN=true).

Troubleshooting ZAP connectivity

Ensure ZAP is running:

docker compose up -d zap


Check JSON view (browser or curl):

http://127.0.0.1:8080/JSON/core/view/version/

On Windows, the agent auto-retries host.docker.internal:8080 if 127.0.0.1 fails.

If ZAP is unavailable, the run continues: browser crawls without proxy, Nuclei runs, reports note counts (ZAP may be 0).

Extending with agents

New scanners can be added by implementing Agent in agent/agents/ and adding them to the pipeline in Orchestrator.run(). Examples included:

ZapAgent wraps ZAP spider/pscan/ascan.

NucleiAgent wraps the Nuclei runner.

Future agents (e.g., XssAgent, CsrfAgent, GophishAgent) should:

Implement name, async run(target, context) -> StageResult.

Return findings + meta (counts, timings, etc.).

Add Nuclei templates to templates/.

Replace rule logic with LLM later (schema in Decision).

Acceptance criteria (Cursor must verify locally)

docker compose up -d zap starts ZAP and port 8080 is listening (healthcheck OK).

python main.py scan:

Opens a visible Chromium window when HEADFUL=true.

Crawls at least the root page of TARGET_URL without throwing.

Uses proxy only when ZAP is reachable; otherwise crawls without proxy (no ERR_TUNNEL_CONNECTION_FAILED).

Runs ZAP spider + active scan (when ZAP is reachable) and writes alerts JSON.

Runs Nuclei (via Docker) and writes logs/nuclei.json.

Produces reports/security_report_*.md and reports/combined.json.

Exits cleanly on Windows without asyncio "I/O operation on closed pipe" messages.

Non-negotiable fixes vs prior issues

No missing attributes.

Strict schema: Any future LLM decisions must conform to Decision in agent/types.py.

Logging: Use RotatingFileHandler, log at INFO. No stack traces on routine failures.

No self-proxy loop: ZAP API never goes through ZAP proxy.

Same-origin crawl by default via ENFORCE_SAME_ORIGIN.

Extra: sample Nuclei template (optional)

Create templates/x-powered-by.yaml:

id: detect-x-powered-by
info:
  name: X-Powered-By Header
  author: you
  severity: info
requests:
  - method: GET
    path:
      - "{{BaseURL}}/"
    matchers:
      - type: word
        part: header
        words: ["X-Powered-By"]


After generating all files, run the commands in README to validate. If anything fails, fix it automatically until all acceptance criteria pass.


---

that's it. this version bakes in: **no self-proxy loop**, **robust ZAP preflight with Windows fallback*

