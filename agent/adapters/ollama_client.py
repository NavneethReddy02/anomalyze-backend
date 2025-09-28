import logging
import base64
import json
import httpx
from typing import List, Dict, Any, Optional
from pathlib import Path

log = logging.getLogger("ollama_client")

class OllamaClient:
    """Client for interacting with Ollama-served LLaVA multimodal model."""
    
    def __init__(self, base_url: str = "http://localhost:11434"):
        self.base_url = base_url
        self.model = "llava"  # LLaVA model name in Ollama
        
    async def analyze_screenshot(self, image_path: Path, prompt: str) -> str:
        """
        Send a screenshot to LLaVA for visual analysis.
        
        Args:
            image_path: Path to the screenshot image
            prompt: Text prompt for the analysis
            
        Returns:
            LLaVA's response as a string
        """
        try:
            # Convert image to base64
            with open(image_path, "rb") as image_file:
                image_base64 = base64.b64encode(image_file.read()).decode('utf-8')
            
            # Prepare the request payload
            payload = {
                "model": self.model,
                "prompt": prompt,
                "images": [image_base64],
                "stream": False
            }
            
            # Send request to Ollama
            async with httpx.AsyncClient(timeout=300.0) as client:  # Increased timeout to 5 minutes
                response = await client.post(
                    f"{self.base_url}/api/generate",
                    json=payload
                )
                response.raise_for_status()
                
                result = response.json()
                return result.get("response", "")
                
        except Exception as e:
            log.error(f"Failed to analyze screenshot with LLaVA: {e}")
            return ""
    
    async def detect_interactable_elements(self, image_path: Path) -> List[Dict[str, Any]]:
        """
        Use LLaVA to detect all interactable elements on the page.
        
        Returns:
            List of dictionaries containing element information and coordinates
        """
        prompt = """
        You are an expert web security tester. Analyze this screenshot of a web page and identify ALL interactable elements that could be used for XSS testing.
        
        For each element, provide:
        - element_type: "input", "button", "textarea", "select", "link", etc.
        - purpose: What this element is for (e.g., "username field", "search box", "submit button")
        - coordinates: [x, y, width, height] bounding box coordinates
        - attributes: Any relevant attributes like type, name, id, placeholder
        
        Return ONLY a valid JSON array of objects. Each object should have:
        {
            "element_type": "input",
            "purpose": "username field", 
            "coordinates": [100, 200, 300, 40],
            "attributes": {"type": "text", "name": "username", "placeholder": "Enter username"}
        }
        
        Focus on elements that accept user input or trigger actions. Be precise with coordinates.
        """
        
        response = await self.analyze_screenshot(image_path, prompt)
        
        try:
            # Extract JSON from response
            json_start = response.find('[')
            json_end = response.rfind(']') + 1
            if json_start != -1 and json_end != -1:
                json_str = response[json_start:json_end]
                return json.loads(json_str)
        except (json.JSONDecodeError, ValueError) as e:
            log.error(f"Failed to parse LLaVA response as JSON: {e}")
            log.debug(f"LLaVA response: {response}")
        
        return []
    
    async def generate_visual_test_plan(self, image_path: Path, elements: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Use LLaVA to generate a coordinate-based test plan for XSS.
        
        Args:
            image_path: Path to the screenshot
            elements: List of detected interactable elements
            
        Returns:
            List of visual test actions
        """
        elements_json = json.dumps(elements, indent=2)
        
        prompt = f"""
        You are an expert XSS penetration tester. Based on this screenshot and the detected elements, generate a precise test plan for XSS vulnerabilities.
        
        Detected elements:
        {elements_json}
        
        For each test case, create actions that:
        1. Click on input fields to focus them
        2. Type XSS payloads into the fields
        3. Click submit buttons to trigger the payloads
        4. Wait for potential alert dialogs
        
        Use the exact coordinates provided for each element. Return ONLY a valid JSON array of test actions.
        
        Each action should have:
        {{
            "action": "click" | "type" | "wait",
            "target_box": [x, y, width, height],
            "payload": "XSS payload string (for type actions)",
            "description": "What this action does"
        }}
        
        Focus on the most promising input fields for XSS testing.
        """
        
        response = await self.analyze_screenshot(image_path, prompt)
        
        try:
            # Extract JSON from response
            json_start = response.find('[')
            json_end = response.rfind(']') + 1
            if json_start != -1 and json_end != -1:
                json_str = response[json_start:json_end]
                return json.loads(json_str)
        except (json.JSONDecodeError, ValueError) as e:
            log.error(f"Failed to parse LLaVA test plan as JSON: {e}")
            log.debug(f"LLaVA response: {response}")
        
        return []
    
    async def generate_fuzz_test_cases(self, user_prompt: str, system_prompt: str) -> str:
        """
        Generate fuzz test cases using LLM for semantic fuzzing.
        
        Args:
            user_prompt: The user prompt containing HTML content to analyze
            system_prompt: The system prompt with instructions for generating test cases
            
        Returns:
            JSON string containing the generated test cases
        """
        try:
            # Prepare the request payload for JSON generation
            payload = {
                "model": "llama3:latest",  # Use available model
                "prompt": f"{system_prompt}\n\n{user_prompt}",
                "format": "json",  # Request JSON output if model supports it
                "stream": False,
                "options": {
                    "temperature": 0.1,
                    "top_p": 0.9,
                    "repeat_penalty": 1.05,
                    "stop": ["```", "```json", "```javascript"]  # Prevent markdown code blocks
                }
            }
            
            # Send request to Ollama
            async with httpx.AsyncClient(timeout=300.0) as client:  # Increased timeout to 5 minutes
                response = await client.post(
                    f"{self.base_url}/api/generate",
                    json=payload
                )
                response.raise_for_status()
                
                result = response.json()
                return result.get("response", "")
                
        except Exception as e:
            log.error(f"Failed to generate fuzz test cases with LLM: {e}")
            log.error(f"Exception type: {type(e).__name__}")
            import traceback
            log.error(f"Traceback: {traceback.format_exc()}")
            return ""