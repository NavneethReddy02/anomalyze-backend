# In agent/adapters/siem_client.py
import json
import logging

log = logging.getLogger("siem_client")

def send_to_siem(finding: dict):
    """
    Formats and sends a security finding to a SIEM.

    This is a placeholder function. In a real-world scenario, this would
    be replaced with a proper SIEM client (e.g., Splunk HEC, ELK Logstash).
    """
    try:
        # For now, we will log the finding to the console in a structured JSON format.
        # This simulates sending the data to a SIEM endpoint.
        siem_log = json.dumps(finding)
        log.info(f"[SIEM_SEND_SUCCESS] {siem_log}")
    except Exception as e:
        log.error(f"[SIEM_SEND_FAIL] Could not serialize or send finding: {finding}. Error: {e}")

