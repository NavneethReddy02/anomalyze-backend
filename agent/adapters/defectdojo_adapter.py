import requests
import logging
from datetime import datetime
from typing import Optional
from agent.config import load_settings

logger = logging.getLogger(__name__)

# Default: skip Dalfox uploads to avoid unsupported scan type errors
DEFECTDOJO_ENABLE_DALFOX_UPLOAD = False

def get_or_create_product(product_name: str, product_type_name: str = "Web Application", settings: Optional[object] = None):
    if settings is None:
        settings = load_settings()
    api_url = f"{settings.DEFECTDOJO_URL}/api/v2/products/"
    headers = {"Authorization": f"Token {settings.DEFECTDOJO_API_KEY}"}

    try:
        response = requests.get(api_url, headers=headers, params={"name": product_name}, timeout=60)
        response.raise_for_status()
        results = response.json().get("results", [])
        if results:
            product_id = results[0]["id"]
            logger.info(f"Found existing product '{product_name}' with ID: {product_id}")
            return product_id
    except requests.exceptions.RequestException as e:
        logger.error(f"Failed to query for product '{product_name}': {e}")
        return None

    logger.info(f"Product '{product_name}' not found. Creating it...")
    try:
        pt_response = requests.get(f"{settings.DEFECTDOJO_URL}/api/v2/product_types/", headers=headers, params={"name": product_type_name}, timeout=60)
        pt_response.raise_for_status()
        pt_results = pt_response.json().get("results", [])
        if not pt_results:
            logger.error(f"Product Type '{product_type_name}' not found. Cannot create product.")
            return None
        product_type_id = pt_results[0]["id"]

        create_data = {"name": product_name, "description": "Automatically created by security agent.", "prod_type": product_type_id}
        response = requests.post(api_url, headers=headers, json=create_data, timeout=60)
        response.raise_for_status()
        product_id = response.json()["id"]
        logger.info(f"Successfully created product '{product_name}' with ID: {product_id}")
        return product_id
    except requests.exceptions.RequestException as e:
        logger.error(f"Failed to create product '{product_name}': {e}")
        if e.response:
            logger.error(f"Response body: {e.response.text}")
        return None

def get_or_create_engagement(product_id: int, engagement_name: str, settings: Optional[object] = None):
    if settings is None:
        settings = load_settings()
    api_url = f"{settings.DEFECTDOJO_URL}/api/v2/engagements/"
    headers = {"Authorization": f"Token {settings.DEFECTDOJO_API_KEY}"}
    
    today = datetime.now().strftime("%Y-%m-%d")

    try:
        response = requests.get(api_url, headers=headers, params={"product": product_id, "name": engagement_name}, timeout=60)
        response.raise_for_status()
        results = response.json().get("results", [])
        if results:
            engagement_id = results[0]["id"]
            logger.info(f"Found existing engagement '{engagement_name}' with ID: {engagement_id}")
            return engagement_id
    except requests.exceptions.RequestException as e:
        logger.error(f"Failed to query for engagement '{engagement_name}': {e}")
        return None

    logger.info(f"Engagement '{engagement_name}' not found. Creating it...")
    try:
        create_data = {
            "name": engagement_name,
            "product": product_id,
            "target_start": today,
            "target_end": today,
            "engagement_type": "CI/CD",
            "status": "In Progress"
        }
        response = requests.post(api_url, headers=headers, json=create_data, timeout=60)
        response.raise_for_status()
        engagement_id = response.json()["id"]
        logger.info(f"Successfully created engagement '{engagement_name}' with ID: {engagement_id}")
        return engagement_id
    except requests.exceptions.RequestException as e:
        logger.error(f"Failed to create engagement '{engagement_name}': {e}")
        if e.response:
            logger.error(f"Response body: {e.response.text}")
        return None

def upload_scan_results(
    product_name: str,
    engagement_name: str,
    scanner_name: str,
    report_file_path: str,
    settings: Optional[object] = None
):
    if settings is None:
        settings = load_settings()
    if not settings.DEFECTDOJO_API_KEY:
        logger.warning("DEFECTDOJO_API_KEY not set. Skipping upload.")
        return

    # Skip Dalfox uploads if disabled
    if scanner_name.lower() in ("dalfox", "dalfox scan", "xss_hunter_dalfox") and not DEFECTDOJO_ENABLE_DALFOX_UPLOAD:
        logger.info(f"Dalfox upload disabled. Report saved locally at: {report_file_path}")
        return

    product_id = get_or_create_product(product_name)
    if not product_id:
        logger.error("Could not get or create product. Aborting upload.")
        return

    engagement_id = get_or_create_engagement(product_id, engagement_name)
    if not engagement_id:
        logger.error("Could not get or create engagement. Aborting upload.")
        return

    api_url = f"{settings.DEFECTDOJO_URL}/api/v2/import-scan/"
    headers = {"Authorization": f"Token {settings.DEFECTDOJO_API_KEY}"}
    
    today = datetime.now().strftime("%Y-%m-%d")

    try:
        with open(report_file_path, "rb") as file:
            files = {"file": file}
            
            # Handle Dalfox scan type by using Generic Findings Import
            scan_type = scanner_name
            if scan_type.lower() in ("dalfox", "dalfox scan", "xss_hunter_dalfox"):
                scan_type = "Generic Findings Import"
                minimum_severity = "Info"
                tags = "dalfox,xss"
            else:
                minimum_severity = None
                tags = None

            data = {
                "scan_date": today,
                "scan_type": scan_type,
                "product_name": product_name,
                "engagement_name": engagement_name,
                "close_old_findings": "true",
                "skip_duplicates": "true",
            }

            if minimum_severity:
                data["minimum_severity"] = minimum_severity
            if tags:
                data["tags"] = tags
            
            response = requests.post(api_url, headers=headers, files=files, data=data, timeout=300)
            response.raise_for_status()
            logger.info(f"Successfully uploaded {scanner_name} report to DefectDojo for product '{product_name}'.")
            return response.json()
    
    except FileNotFoundError:
        logger.error(f"Report file not found at {report_file_path}. Cannot upload to DefectDojo.")
    except requests.exceptions.HTTPError as e:
        if e.response.status_code == 400:
             logger.error(f"DefectDojo returned 'Bad Request'. This might be due to an unsupported scan_type ('{scanner_name}') or an issue with the report file itself.")
        elif e.response.status_code == 403:
            logger.error("DefectDojo API request forbidden. This is likely due to an invalid API key.")
            logger.error("Please verify the DEFECTDOJO_API_KEY in your .env file.")
        else:
            logger.error(f"Failed to upload report to DefectDojo: {e}")
        logger.error(f"Response status code: {e.response.status_code}")
        logger.error(f"Response body: {e.response.text}")
    except requests.exceptions.RequestException as e:
        logger.error(f"A network error occurred while trying to upload to DefectDojo: {e}")
    
    return None