import json
import logging
from openai import OpenAI

log = logging.getLogger("triage")

def format_alerts_for_llm(alerts: list[dict], target_url: str) -> str:
    """Formats a list of ZAP alerts into a structured string for an LLM prompt."""
    if not alerts:
        return "No alerts to process."

    prompt = (
        "You are a security analyst AI. Your sole task is to triage ZAP alerts into a specific JSON format.\n"
        f"The target is {target_url}.\n"
        "Analyze the alerts and provide a summary and identify verifiable findings (e.g., 'SQL Injection').\n"
        "Your response MUST be ONLY a valid JSON object with two keys: 'summary' (a brief text overview) and 'verifiable_findings' (a list of objects).\n"
        "Each object in 'verifiable_findings' must have 'type' and 'target' keys. Example: `{'type': 'Time-Based SQL Injection', 'target': 'https://example.com/login.php'}`.\n"
        "**Crucially, if no findings are verifiable, the 'verifiable_findings' list MUST be an empty array: `[]`. Do not add conversational text or markdown.**\n\n"
        "--- RAW ALERTS ---\n"
    )
    prompt += json.dumps(alerts, indent=2)
    return prompt

def triage_alerts_with_llm(user_prompt: str, system_prompt: str) -> str:
    """Sends a prompt to a local LLM via Ollama and returns the response."""
    try:
        client = OpenAI(base_url="http://localhost:11434/v1", api_key="ollama")
        response = client.chat.completions.create(
            model="llama3",
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            temperature=0.1,
            response_format={"type": "json_object"},
        )
        return response.choices[0].message.content.strip()
    except Exception as e:
        log.error(f"Error during local LLM call: {e}")
        return '{"summary": "An error occurred while contacting the local LLM.", "verifiable_findings": []}'