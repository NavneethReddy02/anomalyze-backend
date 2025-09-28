import logging
import subprocess
import json
import shutil
from pathlib import Path
from typing import List, Optional

log = logging.getLogger("nuclei")

class NucleiRunner:
    def __init__(self):
        self.is_installed = shutil.which("nuclei") is not None
        if not self.is_installed:
            log.error("The 'nuclei' command was not found. Please install it and ensure it is in your system's PATH.")
            log.error("See: https://nuclei.projectdiscovery.io/nuclei/install/")

    def update_templates(self):
        if not self.is_installed: 
            return
        """Runs the command to update Nuclei templates to the latest version."""
        log.info("Checking for Nuclei template updates...")
        try:
            # Use -ut flag for silent update with shorter timeout
            # First try a quick check to see if templates exist
            result = subprocess.run(["nuclei", "-version"], capture_output=True, text=True, timeout=10)
            if result.returncode != 0:
                log.warning("Nuclei version check failed, skipping template update")
                return
                
            # Try to update templates with a reasonable timeout
            subprocess.run(["nuclei", "-ut"], capture_output=True, text=True, check=True, timeout=60)
            log.info("Nuclei templates are up to date.")
        except subprocess.TimeoutExpired:
            log.warning("Nuclei template update timed out after 60 seconds. Continuing with existing templates.")
        except (subprocess.CalledProcessError) as e:
            log.warning(f"Could not update Nuclei templates: {e.stderr or e}. Continuing with existing templates.")
        except FileNotFoundError:
            log.error("The 'nuclei' command was not found. Please ensure it is installed and in your system's PATH.")
        except Exception as e:
            log.warning(f"An unexpected error occurred during Nuclei template update: {e}. Continuing with existing templates.")

    def run(
        self, 
        target: str, 
        technologies: Optional[List[str]] = None,
        concurrency: int = 50,
        rate_limit: int = 150,
        severity: str = "high,critical",
        templates_dir: str = "templates"
    ) -> List[dict]:
        """Runs a highly configurable and targeted Nuclei scan."""
        if not self.is_installed:
            log.warning("Skipping Nuclei scan because the tool is not installed.")
            return []
        
        log.info(f"Running high-performance Nuclei scan on {target}")
        
        Path(templates_dir).mkdir(exist_ok=True)
        Path("logs").mkdir(exist_ok=True)
        out_file = Path("logs/nuclei.json")
        
        # Base command with performance tuning
        docker_available = shutil.which("docker") is not None
        if docker_available:
            cmd = [
                "docker","run","--rm",
                "-v", f"{Path(templates_dir).resolve()}:/templates",
                "projectdiscovery/nuclei:latest",
                "-u", target,
                "-t", "/templates",
                "-c", str(concurrency),
                "-rl", str(rate_limit),
                "-s", severity,
                "-headless",  # Enable browser-based scanning for advanced templates
                "-json"
            ]
        else:
            cmd = [
                "nuclei", "-u", target,
                "-t", templates_dir,
                "-c", str(concurrency),
                "-rl", str(rate_limit),
                "-s", severity,
                "-headless",  # Enable browser-based scanning for advanced templates
                "-json"
            ]

        # Technology targeting logic
        if technologies:
            tags = [tech.lower() for tech in technologies]
            cmd.extend(["-tags", ",".join(tags)])
            log.info(f"Applying Nuclei technology tags: {', '.join(tags)}")
        else:
            generic_tags = "cve,osint,default-logins,misconfiguration"
            cmd.extend(["-tags", generic_tags])
            log.info(f"No specific technologies found. Using generic tags: {generic_tags}")

        log.info(f"Running high-performance Nuclei with concurrency={concurrency}, rate_limit={rate_limit}, severity={severity}")
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        results=[]
        if proc.stdout:
            for line in proc.stdout:  # streaming JSON lines
                try:
                    obj = json.loads(line.strip())
                    results.append(obj)
                except json.JSONDecodeError:
                    log.debug(line.strip())
        proc.wait()
        out_file.write_text(json.dumps(results, indent=2), encoding="utf-8")
        return results

