import logging
from webtech import WebTech

log = logging.getLogger("tech_scanner")

class TechScanner:
    def __init__(self):
        try:
            self.webtech = WebTech()
        except Exception as e:
            log.error(f"Failed to initialize WebTech: {e}")
            self.webtech = None

    def analyze(self, url: str) -> list[str]:
        """Analyzes a URL and returns a list of identified technologies."""
        if not self.webtech:
            log.warning("WebTech not available, skipping technology scan.")
            return []
        
        try:
            # The start_from_url method is the correct one to use.
            report = self.webtech.start_from_url(url, timeout=20)
            # Handle both dictionary and object response formats
            tech_list = report.get('tech', []) if isinstance(report, dict) else getattr(report, 'tech', [])
            tech_names = sorted([
                tech.get('name', tech['name']) if isinstance(tech, dict) else tech.name
                for tech in tech_list
            ])
            log.info(f"Identified technologies on {url}: {tech_names}")
            return tech_names
        except Exception as e:
            if "make sure to start the browser" in str(e).lower():
                log.error(f"WebTech failed. A required browser might be missing. Run 'playwright install'.")
            log.error(f"Error during technology analysis for {url}: {e}")
            return []