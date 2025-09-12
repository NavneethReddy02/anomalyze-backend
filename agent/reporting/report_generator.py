import json
import datetime
import logging
from pathlib import Path
from typing import List, Dict
from agent.database import SessionLocal
from agent import models

log = logging.getLogger("report")

def write_markdown(
    scan_id: int
) -> Path:
    # Get database session
    db = SessionLocal()
    
    try:
        # Query scan result and vulnerabilities
        scan_result = db.query(models.ScanResult).filter(models.ScanResult.id == scan_id).first()
        if not scan_result:
            raise ValueError(f"Scan with ID {scan_id} not found")
        
        vulnerabilities = db.query(models.Vulnerability).filter(models.Vulnerability.scan_id == scan_id).all()
        
        Path("reports").mkdir(exist_ok=True)
        md_path = Path(f"reports/security_report_{datetime.datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.md")

        # --- Data Processing ---
        all_findings = vulnerabilities
        
        # Group findings by severity
        severities = ["High", "Medium", "Low", "Informational"]
        grouped_findings = {sev: [] for sev in severities}
        for finding in all_findings:
            severity = finding.severity.capitalize() if finding.severity else "Informational"
            if severity in severities:
                grouped_findings[severity].append(finding)

        # --- Build the Report ---
        buf = []
        buf.append(f"# Web Security Assessment Report\n\n")
        buf.append(f"**Target:** `{scan_result.target_url}`\n")
        buf.append(f"**Date:** {scan_result.created_at.strftime('%Y-%m-%d %H:%M:%S UTC')}\n\n")

        # --- Executive Summary ---
        buf.append("## Executive Summary\n\n")
        buf.append("This report details the findings of an automated security assessment. "
                   "The agent performed reconnaissance, dynamic scanning, and interactive analysis to identify potential vulnerabilities.\n\n")
        buf.append(f"- **Total Findings:** {len(all_findings)}\n")
        buf.append(f"- **High Severity:** {len(grouped_findings['High'])}\n")
        buf.append(f"- **Medium Severity:** {len(grouped_findings['Medium'])}\n\n")
        buf.append("--- \n\n")

        # --- High Severity Findings First ---
        if grouped_findings['High']:
            buf.append("## 💎 High Severity Findings\n\n")
            buf.append("| Finding | Description |\n")
            buf.append("| --- | --- |\n")
            for finding in grouped_findings['High']:
                buf.append(f"| {finding.name} | {finding.description} |\n")
            buf.append("\n")

        # --- Detailed Findings by Severity ---
        buf.append("## Detailed Findings\n\n")
        for severity in ["Medium", "Low", "Informational"]:
            if grouped_findings[severity]:
                buf.append(f"### {severity} Severity\n\n")
                buf.append("| Finding | Description |\n")
                buf.append("| --- | --- |\n")
                for finding in grouped_findings[severity]:
                    buf.append(f"| {finding.name} | {finding.description} |\n")
                buf.append("\n")

        md_path.write_text("".join(buf), encoding="utf-8")
        log.info(f"Professional Markdown report generated: {md_path}")
        return md_path
        
    finally:
        db.close()

def write_json(
    scan_id: int
) -> Path:
    """Writes a comprehensive JSON report with all scan data."""
    # Get database session
    db = SessionLocal()
    
    try:
        # Query scan result and vulnerabilities
        scan_result = db.query(models.ScanResult).filter(models.ScanResult.id == scan_id).first()
        if not scan_result:
            raise ValueError(f"Scan with ID {scan_id} not found")
        
        vulnerabilities = db.query(models.Vulnerability).filter(models.Vulnerability.scan_id == scan_id).all()
        
        # Convert vulnerabilities to dict format
        vulnerabilities_data = []
        for vuln in vulnerabilities:
            vulnerabilities_data.append({
                "name": vuln.name,
                "description": vuln.description,
                "severity": vuln.severity
            })
        
        report_data = {
            "target": scan_result.target_url,
            "scan_timestamp_utc": scan_result.created_at.isoformat(),
            "summary": {
                "total_vulnerabilities": len(vulnerabilities),
                "high_severity": len([v for v in vulnerabilities if v.severity and v.severity.lower() == "high"]),
                "medium_severity": len([v for v in vulnerabilities if v.severity and v.severity.lower() == "medium"]),
                "low_severity": len([v for v in vulnerabilities if v.severity and v.severity.lower() == "low"]),
                "informational": len([v for v in vulnerabilities if v.severity and v.severity.lower() == "informational"])
            },
            "vulnerabilities": vulnerabilities_data,
        }

        p = Path("reports/combined_report.json")
        p.write_text(json.dumps(report_data, indent=2), encoding="utf-8")
        return p
        
    finally:
        db.close()