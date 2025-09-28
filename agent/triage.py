import json
import logging
import re
from openai import OpenAI
from pydantic import ValidationError
from agent.models import Decision

log = logging.getLogger("triage")

def format_alerts_for_llm(alerts: list[dict], target_url: str) -> str:
    """Formats a list of ZAP alerts into a structured string for an LLM prompt."""
    if not alerts:
        return "No alerts to process."

    prompt = (
        "You are a security triage assistant. Analyze the following JSON array of vulnerability alerts. "
        "Your task is to decide on the next action for each alert. "
        "You MUST respond with ONLY a valid JSON array of 'Decision' objects. "
        "Do not include any introductory text, explanations, or markdown formatting. "
        "The JSON should conform to this structure: "
        "[{\"action\": \"ACCEPT\" | \"REJECT\" | \"INVESTIGATE\", \"reason\": \"A brief justification for your decision.\"}]\n\n"
        f"Target URL: {target_url}\n\n"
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

def parse_llm_response_resilient(llm_response: str) -> list:
    """
    Robustly parses an LLM's string output to extract a list of valid Pydantic models.
    Handles markdown code fences and Pydantic validation errors.
    """
    if not isinstance(llm_response, str):
        return []

    # 1. Extract content from markdown code fence if present
    match = re.search(r"```json\n(.*?)\n```", llm_response, re.DOTALL)
    if match:
        json_str = match.group(1)
    else:
        # Fallback for raw JSON output
        json_str = llm_response

    # 2. Try to load the JSON data
    try:
        data = json.loads(json_str)
    except json.JSONDecodeError:
        log.error(f"Triage JSON parsing failed. Raw response: {llm_response[:500]}...")
        return []

    if not isinstance(data, list):
        log.warning("LLM triage output was not a list.")
        return []

    # 3. Validate each item with Pydantic, gracefully skipping invalid ones
    validated_items = []
    for item in data:
        try:
            validated_item = Decision.model_validate(item)
            validated_items.append(validated_item)
        except ValidationError as e:
            log.error(f"Pydantic validation failed for item: {item}. Error: {e}")
            continue  # Skip invalid item and continue processing

    return validated_items