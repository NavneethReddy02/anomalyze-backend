# AI Security Agent Configuration Guide

## Environment Variables

Create a `.env` file in the project root with the following variables:

### ZAP Scanner Configuration
```bash
ZAP_HOST=127.0.0.1
ZAP_PORT=8090
ZAP_API_KEY=devsecret
```

### Browser Configuration
```bash
HEADFUL=false
MAX_DEPTH=2
MAX_PAGES=10
ENFORCE_SAME_ORIGIN=true
```

### Application Credentials (Required for Authenticated Scans)
```bash
APP_USERNAME="user@example.com"
APP_PASSWORD="password123"
```

### Login Form Selectors (MUST be unique for the target login page)

**Important:** Use your browser's "Inspect Element" to find unique IDs or attributes.

```bash
APP_LOGIN_USER_SELECTOR="input#username"
APP_LOGIN_PASS_SELECTOR="input#password"
APP_LOGIN_SUBMIT_SELECTOR="button[type='submit']"
```

## Common Selector Patterns

### By ID
```bash
APP_LOGIN_USER_SELECTOR="input#username"
APP_LOGIN_PASS_SELECTOR="input#password"
```

### By Name Attribute
```bash
APP_LOGIN_USER_SELECTOR="input[name='username']"
APP_LOGIN_PASS_SELECTOR="input[name='password']"
```

### By Placeholder Text
```bash
APP_LOGIN_USER_SELECTOR="input[placeholder*='username']"
APP_LOGIN_PASS_SELECTOR="input[placeholder*='password']"
```

### By Input Type
```bash
APP_LOGIN_USER_SELECTOR="input[type='email']"
APP_LOGIN_PASS_SELECTOR="input[type='password']"
```

### By CSS Class
```bash
APP_LOGIN_USER_SELECTOR="input.login-field"
APP_LOGIN_PASS_SELECTOR="input.form-control"
```

## Example Configurations for Common Applications

### WordPress Admin
```bash
APP_LOGIN_USER_SELECTOR="input#user_login"
APP_LOGIN_PASS_SELECTOR="input#user_pass"
APP_LOGIN_SUBMIT_SELECTOR="input#wp-submit"
```

### Django Admin
```bash
APP_LOGIN_USER_SELECTOR="input[name='username']"
APP_LOGIN_PASS_SELECTOR="input[name='password']"
APP_LOGIN_SUBMIT_SELECTOR="input[type='submit']"
```

### React/Modern SPA
```bash
APP_LOGIN_USER_SELECTOR="input[type='email']"
APP_LOGIN_PASS_SELECTOR="input[type='password']"
APP_LOGIN_SUBMIT_SELECTOR="button[type='submit']"
```

### Custom Application
```bash
APP_LOGIN_USER_SELECTOR="input[placeholder*='email']"
APP_LOGIN_PASS_SELECTOR="input[placeholder*='password']"
APP_LOGIN_SUBMIT_SELECTOR="button:has-text('Sign In')"
```

## Testing Your Selectors

Before running the agent, test your selectors manually in your browser's developer console:

```javascript
// Test username field
document.querySelector('input#username')

// Test password field
document.querySelector('input#password')

// Test submit button
document.querySelector('button[type="submit"]')
```

If any selector returns `null`, it's not unique enough and needs to be refined.

