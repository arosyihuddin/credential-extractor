# Credential Extractor

Automated credential extraction tool for AI service providers using **headless browser automation with OAuth support** and anti-detection features.

## Features

- 🤖 **Headless Browser Automation** - Uses Rod (Chrome DevTools Protocol) for reliable automation
- 🔐 **OAuth 2.0 Support** - Full OAuth PKCE flow implementation for all providers
- 🥷 **Stealth Mode** - Built-in anti-detection features to bypass bot detection
- 🎭 **Human-like Behavior** - Randomized typing speed, mouse movements, and delays
- 📦 **Batch Processing** - Extract multiple credentials from a file
- 🔄 **Retry Logic** - Automatic retry with exponential backoff
- 📝 **JSON Output** - Compatible with CLIProxyAPI auth system
- 🎯 **12 Providers** - Support for Cursor, iFlow, GitLab, Codex, Claude, Antigravity, Gemini, Kiro, Kimi, CodeBuddy, GitHub Copilot, Kilo
- ⚡ **Concurrent Extraction** - Process multiple providers simultaneously
- 🔒 **2FA/Captcha Detection** - Automatic detection with manual intervention support
- 🔑 **Device Flow Support** - RFC 8628 device authorization grant for providers that support it
- 🎨 **Fingerprint Generation** - Machine fingerprinting for Kiro (AWS SSO OIDC)

## Installation

### Prerequisites

- Go 1.21 or higher
- Chrome/Chromium browser (will be downloaded automatically by Rod)

### Build from Source

```bash
# Clone or navigate to the project
cd credential-extractor

# Install dependencies
go mod download

# Build the binary
go build -o extractor ./cmd/extractor

# Or use Make
make build
```

## Usage

### Single Extraction

Extract credentials for a single account:

```bash
./extractor extract single <provider> <email> <password>

# Example
./extractor extract single cursor user@example.com mypassword123

# With debug logging
./extractor extract single cursor user@example.com mypassword123 --debug

# With custom output directory
./extractor extract single cursor user@example.com mypassword123 --output ./tokens

# With custom callback port (for OAuth providers)
./extractor extract single iflow user@example.com mypassword123 --callback-port 12345
```

### Batch Extraction

Extract multiple credentials from a file:

```bash
./extractor extract batch <file>

# Example
./extractor extract batch credentials.txt

# With concurrency (process multiple at once)
./extractor extract batch credentials.txt --concurrent 3

# With delay between attempts
./extractor extract batch credentials.txt --delay 10s
```

#### Credentials File Format

Create a file with one credential per line in the format `provider:email:password`:

```
# credentials.txt
cursor:user1@example.com:password123
iflow:user2@example.com:password456
gitlab:user3@example.com:password789
codex:user4@example.com:password000
claude:user5@example.com:password111
gemini:user6@gmail.com:password222
antigravity:user7@gmail.com:password333
kiro:user8@example.com:password444
kimi:user9@example.com:password555
codebuddy:user10@example.com:password666
copilot:user11@example.com:password777
kilo:user12@example.com:password888
```

Lines starting with `#` are treated as comments and will be ignored.

### How OAuth Extraction Works

This tool uses **headless browser automation** to perform OAuth flows automatically:

#### **Standard OAuth Providers**

1. **Cursor** - PKCE + Polling flow
   - Opens OAuth URL in headless browser
   - Automatically fills login form if redirected to authenticator
   - Polls for tokens after authentication

2. **iFlow** - Standard OAuth with callback
   - Starts local callback server
   - Opens OAuth URL in headless browser
   - Automatically fills login form
   - Exchanges authorization code for tokens

3. **Claude** - OAuth PKCE with callback
   - Starts local callback server
   - Opens OAuth URL in headless browser
   - Automatically fills login form
   - Exchanges code for tokens using PKCE

4. **Codex/OpenAI** - OAuth PKCE with callback
   - Similar to Claude
   - Supports JWT parsing for user info

5. **Gemini & Antigravity** - Google OAuth
   - Multi-step Google login (email → next → password → next)
   - Automatic consent screen handling
   - Exchanges code for Google OAuth tokens

6. **GitLab** - Direct login (session cookies)
   - Note: Full OAuth requires registered application
   - Currently extracts session cookies after login

#### **Device Flow Providers (RFC 8628)**

7. **Kiro** - AWS SSO OIDC with Builder ID
   - Registers OIDC client with AWS
   - Starts device authorization flow
   - Opens verification URL in headless browser
   - Auto-login and auto-authorize
   - Polls AWS SSO OIDC for tokens
   - **Special:** Uses machine fingerprinting for anti-detection

8. **Kimi** (Moonshot AI) - Device Authorization Grant
   - Requests device code from Kimi OAuth server
   - Opens verification URL in headless browser
   - Auto-login and auto-authorize
   - Polls for tokens until authorization complete

9. **GitHub Copilot** - GitHub Device Flow
   - Requests device code from GitHub
   - Opens GitHub verification URL
   - Auto-login to GitHub account
   - Auto-authorize Copilot access
   - Polls GitHub OAuth for tokens

10. **Kilo** - Simple Device Flow
    - Initiates device flow with Kilo API
    - Opens verification URL
    - Auto-login and auto-authorize
    - Polls for token until complete

#### **Custom Polling Providers**

11. **CodeBuddy** (Tencent) - Custom Polling Flow
    - Fetches auth state from Tencent API
    - Opens auth URL in headless browser
    - Auto-login with Tencent account
    - Auto-authorize
    - Polls custom endpoint with state parameter

### 2FA and Captcha Handling

The tool automatically detects 2FA and captcha challenges:

- When detected, the tool pauses and displays a message
- You have up to 5 minutes to manually complete the challenge
- The tool will automatically resume once completed
- If timeout occurs, the extraction fails and can be retried

### List Providers

Show all available providers:

```bash
./extractor list providers
```

### Validate Credentials File

Validate the format of a credentials file before extraction:

```bash
./extractor validate credentials.txt
```

## Configuration

### Main Configuration

Edit `configs/config.yaml` to customize behavior:

```yaml
browser:
  headless: true          # Run browser in headless mode
  timeout: 30s            # Browser operation timeout
  no_sandbox: false       # Disable sandbox (use with caution)

extractors:
  retry_attempts: 3       # Number of retry attempts
  retry_delay: 5s         # Initial delay between retries
  concurrent_limit: 1     # Max concurrent extractions
  default_timeout: 60s    # Default extraction timeout

output:
  directory: "../CLIProxyAPIPlus/auths"  # Output directory
  format: "json"                          # Output format
  filename_pattern: "{provider}-{email}.json"  # Filename pattern

logging:
  level: "info"           # Log level (debug, info, warn, error)
  file: "extractor.log"   # Log file path
```

### Provider Configuration

Edit `configs/providers.yaml` to customize provider-specific settings:

```yaml
providers:
  cursor:
    enabled: true
    login_url: "https://cursor.com/login"
    timeout: 60s
    selectors:
      email: "input[type='email']"
      password: "input[type='password']"
      submit: "button[type='submit']"
```

## Supported Providers

| Provider | Status | Notes |
|----------|--------|-------|
| Cursor | ✅ Implemented | Email/password login |
| iFlow | ✅ Implemented | Email/password login |
| GitLab | ✅ Implemented | Email/password login |
| Codex | ✅ Implemented | Email/password login |
| Claude/Anthropic | ✅ Implemented | Email/password login |
| Antigravity | ✅ Implemented | Email/password login |
| Gemini | ✅ Implemented | Email/password login |
| GitHub Copilot | ❌ Not supported | Uses device code flow |
| Kilo | ❌ Not supported | Uses device code flow |
| Kiro | ❌ Not supported | Uses OAuth/device code |

## Output Format

Extracted tokens are saved as JSON files compatible with CLIProxyAPI:

```json
{
  "type": "cursor",
  "access_token": "...",
  "refresh_token": "...",
  "timestamp": 1234567890,
  "expires_at": "2024-01-01T00:00:00Z",
  "sub": "user-id",
  "email": "user@example.com"
}
```

## Troubleshooting

### Bot Detection

If you encounter bot detection:

1. **Disable headless mode**: `--headless=false`
2. **Increase delays**: Edit `configs/config.yaml` to increase retry delays
3. **Use residential proxy**: Configure proxy in browser settings
4. **Manual intervention**: Some sites may require manual captcha solving

### Login Failures

If login fails:

1. **Check credentials**: Verify email and password are correct
2. **Check selectors**: Provider may have changed their login page
3. **Enable debug logging**: Use `--debug` flag to see detailed logs
4. **Check for 2FA**: Tool currently doesn't support 2FA

### Timeout Errors

If extraction times out:

1. **Increase timeout**: Use longer timeout in config
2. **Check network**: Ensure stable internet connection
3. **Check provider status**: Provider site may be down

## Development

### Project Structure

```
credential-extractor/
├── cmd/extractor/          # CLI entry point
├── internal/
│   ├── browser/            # Browser automation
│   ├── extractors/         # Provider-specific extractors
│   ├── models/             # Data models
│   ├── output/             # Output formatting
│   └── utils/              # Utility functions
├── configs/                # Configuration files
├── examples/               # Example files
└── README.md
```

### Adding a New Provider

1. Create a new extractor in `internal/extractors/`
2. Implement the `Extractor` interface
3. Register the extractor in `internal/extractors/registry.go`
4. Add provider config to `configs/providers.yaml`
5. Test the extraction

Example:

```go
// internal/extractors/newprovider.go
package extractors

type NewProviderExtractor struct {
    *BaseExtractor
}

func (e *NewProviderExtractor) Name() string {
    return "newprovider"
}

func (e *NewProviderExtractor) Extract(ctx context.Context, cred *models.Credential) (*models.Token, error) {
    // Implementation
}
```

## Security Considerations

⚠️ **Important Security Notes:**

1. **Never commit credentials**: Add `credentials.txt` to `.gitignore`
2. **Protect output tokens**: Token files contain sensitive authentication data
3. **Use secure storage**: Store credentials and tokens securely
4. **Rotate credentials**: Regularly rotate passwords and tokens
5. **Monitor usage**: Check for unauthorized access to your accounts

## License

This tool is for educational and authorized use only. Users are responsible for complying with the terms of service of the providers they authenticate with.

## Contributing

Contributions are welcome! Please:

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests if applicable
5. Submit a pull request

## Support

For issues, questions, or contributions, please open an issue on the project repository.
