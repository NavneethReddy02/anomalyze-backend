import logging
import time
from zapv2 import ZAPv2

log = logging.getLogger("zap")

class ZAPClient:
    def __init__(self, host: str, port: int, api_key: str):
        self.zap = ZAPv2(apikey=api_key, proxies={'http': f'http://{host}:{port}', 'https': f'http://{host}:{port}'})
        self.context_id = None
        self.user_id = None

    def setup_scan(self, target_url: str, login_url: str, login_success_regex: str, username: str, password: str):
        """A high-level method to configure the entire authenticated scan context."""
        log.info("Setting up ZAP context for authenticated scan...")
        self._create_context(target_url)
        self._setup_authentication(login_url, login_success_regex, username, password)
        log.info("ZAP setup complete.")

    def _create_context(self, target_url: str):
        """Creates a new ZAP context and sets its scope."""
        self.context_id = self.zap.context.new_context('auth_context')
        self.zap.context.include_in_context('auth_context', f'{target_url}.*')
        log.info(f"Context '{self.context_id}' created and scoped for {target_url}")

    def _setup_authentication(self, login_url: str, login_success_regex: str, username: str, password: str):
        """Configures form-based authentication and a test user."""
        login_post_data = f'username={{%username%}}&password={{%password%}}' # Customize if needed
        self.zap.authentication.set_authentication_method(
            self.context_id,
            'formBasedAuthentication',
            f'loginUrl={login_url}&loginRequestData={login_post_data}'
        )
        self.zap.authentication.set_logged_in_indicator(self.context_id, login_success_regex)
        
        # Create the user
        self.user_id = self.zap.users.new_user(self.context_id, username)
        self.zap.users.set_authentication_credentials(
            self.context_id,
            self.user_id,
            f'username={username}&password={password}'
        )
        self.zap.users.set_user_enabled(self.context_id, self.user_id, 'true')
        self.zap.forcedUser.set_forced_user(self.context_id, self.user_id)
        self.zap.forcedUser.set_forced_user_mode_enabled('true')
        log.info(f"Authentication configured for user '{username}' (id={self.user_id})")

    def run_ajax_spider(self, target_url: str, timeout_mins: int = 5):
        """Runs the Ajax Spider to discover content in modern apps."""
        log.info(f"Starting Ajax Spider on {target_url}")
        scan_id = self.zap.ajaxSpider.scan_as_user(self.context_id, self.user_id, target_url)
        
        timeout = time.time() + (timeout_mins * 60)
        while self.zap.ajaxSpider.status() == 'running':
            if time.time() > timeout:
                log.warning("Ajax Spider timed out.")
                break
            time.sleep(10)
        log.info("Ajax Spider complete.")

    def run_active_scan(self):
        """Runs a context-aware, authenticated active scan."""
        log.info("Starting authenticated active scan...")
        scan_id = self.zap.ascan.scan_as_user(contextid=self.context_id, userid=self.user_id, url=None)
        while int(self.zap.ascan.status(scan_id)) < 100:
            log.info(f"Active scan progress: {self.zap.ascan.status(scan_id)}%")
            time.sleep(10)
        log.info("Active scan complete.")
    
    def get_alerts(self):
        return self.zap.core.alerts()
    
    def save_report(self, report_path: str, report_format: str = "XML"):
        """Saves a ZAP report to the specified path."""
        try:
            if report_format.upper() == "JSON":
                report_data = self.zap.core.jsonreport()
            elif report_format.upper() == "XML":
                report_data = self.zap.core.xmlreport()
            elif report_format.upper() == "HTML":
                report_data = self.zap.core.htmlreport()
            else:
                log.error(f"Unsupported report format: {report_format}")
                return None
                
            with open(report_path, 'w', encoding='utf-8') as f:
                f.write(report_data)
            log.info(f"ZAP {report_format} report saved to: {report_path}")
            return report_path
        except Exception as e:
            log.error(f"Failed to save ZAP report: {e}")
            return None