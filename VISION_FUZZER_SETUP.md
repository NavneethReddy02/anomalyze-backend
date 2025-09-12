# Vision-Based Interactive Fuzzer Setup Guide

## Overview

The Vision-Based Interactive Fuzzer represents the most advanced capability of the AI security agent, enabling visual understanding and testing of web pages using the LLaVA multimodal model.

## Architecture

```
┌─────────────────┐    ┌──────────────────┐    ┌─────────────────┐
│   Screenshot    │───▶│   LLaVA Vision   │───▶│  Visual Plan    │
│   Capture       │    │   Analysis       │    │  Generation     │
└─────────────────┘    └──────────────────┘    └─────────────────┘
         │                       │                       │
         ▼                       ▼                       ▼
┌─────────────────┐    ┌──────────────────┐    ┌─────────────────┐
│   Element       │    │   Coordinate-    │    │   Execute       │
│   Detection     │    │   Based Actions  │    │   Visual Plan   │
└─────────────────┘    └──────────────────┘    └─────────────────┘
```

## Prerequisites

### 1. Install Ollama
```bash
# Download and install Ollama from https://ollama.ai
# Or use package manager:
curl -fsSL https://ollama.ai/install.sh | sh
```

### 2. Install LLaVA Model
```bash
# Pull the LLaVA model (this may take several minutes)
ollama pull llava

# Verify installation
ollama list
```

### 3. Start Ollama Service
```bash
# Start Ollama in the background
ollama serve

# Verify it's running
curl http://localhost:11434/api/tags
```

## Configuration

### Environment Variables
Add these to your `.env` file:

```bash
# Ollama Configuration
OLLAMA_HOST=localhost
OLLAMA_PORT=11434
OLLAMA_MODEL=llava
```

### Dependencies
Add to `requirements.txt`:
```
httpx>=0.24.0
```

## How It Works

### Stage 1: "See" - Visual Analysis
1. **Screenshot Capture**: Takes a full-page screenshot of the target URL
2. **Element Detection**: LLaVA analyzes the image to identify:
   - Input fields (text, email, password, textarea)
   - Buttons (submit, clickable elements)
   - Form elements and their purposes
   - Precise bounding box coordinates for each element

### Stage 2: "Do" - Visual Testing
1. **Test Plan Generation**: LLaVA creates coordinate-based test actions:
   - Click actions on specific elements
   - Type actions with XSS payloads
   - Wait actions for alert dialogs
2. **Execution**: Playwright executes actions using precise mouse coordinates
3. **Vulnerability Detection**: Monitors for alert dialogs indicating XSS

## Key Features

### Visual Understanding
- **No CSS Selectors Required**: Works with any web page layout
- **Dynamic Element Detection**: Adapts to complex, modern UIs
- **Coordinate-Based Interaction**: Precise targeting of visual elements

### Advanced Intelligence
- **Contextual Analysis**: Understands element purposes and relationships
- **Smart Payload Selection**: Chooses appropriate XSS payloads per element type
- **Multi-Modal Processing**: Combines visual and textual understanding

### Robust Execution
- **Error Handling**: Graceful handling of coordinate calculation errors
- **Alert Detection**: Real-time monitoring for vulnerability confirmation
- **Screenshot Logging**: Saves screenshots for debugging and analysis

## Usage Examples

### Basic Usage
```bash
# Run with vision-based fuzzing
python main.py scan https://example.com/login
```

### With Authentication
```bash
# Configure login selectors and run
export APP_USERNAME="admin"
export APP_PASSWORD="password123"
export APP_LOGIN_USER_SELECTOR="input[type='email']"
export APP_LOGIN_PASS_SELECTOR="input[type='password']"
export APP_LOGIN_SUBMIT_SELECTOR="button[type='submit']"

python main.py scan https://example.com/login
```

## Troubleshooting

### Common Issues

1. **Ollama Not Running**
   ```bash
   # Check if Ollama is running
   curl http://localhost:11434/api/tags
   
   # Start Ollama if not running
   ollama serve
   ```

2. **LLaVA Model Not Found**
   ```bash
   # Pull the model
   ollama pull llava
   
   # Verify installation
   ollama list
   ```

3. **Coordinate Calculation Errors**
   - Check screenshot quality in `logs/` directory
   - Verify element detection accuracy
   - Review LLaVA response logs

4. **Timeout Issues**
   - LLaVA processing can take 30-60 seconds per request
   - Consider increasing timeout values for large pages
   - Monitor system resources during processing

### Debug Mode
Enable detailed logging:
```bash
export LOG_LEVEL=DEBUG
python main.py scan https://example.com
```

## Performance Considerations

### Resource Requirements
- **RAM**: 8GB+ recommended for LLaVA model
- **GPU**: Optional but recommended for faster processing
- **Storage**: ~4GB for LLaVA model

### Optimization Tips
- Use smaller page sizes for faster processing
- Consider running on GPU-enabled systems
- Monitor memory usage during large scans

## Security Considerations

### Data Privacy
- Screenshots are saved locally in `logs/` directory
- No data is sent to external services (Ollama runs locally)
- Consider clearing screenshots after testing

### Model Security
- LLaVA model runs entirely locally
- No external API calls for vision processing
- Full control over data and processing

## Future Enhancements

### Planned Features
- **Multi-Page Analysis**: Analyze multiple pages in sequence
- **Advanced Payloads**: More sophisticated XSS payload generation
- **Visual Regression**: Compare screenshots across different states
- **Custom Models**: Support for custom vision models

### Integration Opportunities
- **CI/CD Integration**: Automated security testing in pipelines
- **Custom Dashboards**: Visual reporting of findings
- **API Endpoints**: REST API for programmatic access

## Support

For issues and questions:
1. Check the logs in `logs/` directory
2. Verify Ollama and LLaVA installation
3. Review configuration settings
4. Check system resource usage

The Vision-Based Interactive Fuzzer represents the cutting edge of AI-powered security testing, combining visual understanding with precise interaction capabilities to find vulnerabilities that traditional scanners miss.

