# Mobile Security Platform Setup Guide

## Prerequisites

- Docker and Docker Compose
- Python 3.9+
- GitHub repository with Actions enabled
- Jira instance with API access
- Mobile app files (APK/IPA) to scan

## Quick Setup

### 1. Clone and Configure

```bash
git clone <your-repo-url>
cd mobile-security-platform

# Copy environment template
cp .env.example .env

# Edit .env with your configuration
nano .env
```

### 2. GitHub Secrets Configuration

Add these secrets to your GitHub repository:

- `MOBSF_API_KEY`: Your MobSF API key
- `JIRA_URL`: Your Jira instance URL
- `JIRA_USERNAME`: Your Jira username/email
- `JIRA_API_TOKEN`: Your Jira API token
- `JIRA_PROJECT_KEY`: Jira project key for security issues

### 3. Jira Setup

1. **Create API Token:**
   - Go to Jira → Profile → Personal Access Tokens
   - Create new token with appropriate permissions

2. **Create Project:**
   - Create a new Jira project for security issues
   - Note the project key (e.g., "SEC")

3. **Configure Issue Types:**
   - Ensure "Bug" issue type exists
   - Optional: Create custom "Security" issue type

### 4. Local Development Setup

```bash
# Install Python dependencies
pip install -r requirements.txt

# Start MobSF with Docker
docker-compose -f docker/docker-compose.yml up -d mobsf

# Wait for MobSF to be ready
curl -f http://localhost:8000

# Create directories
mkdir -p mobile-apps scan-results
```

### 5. Test the Platform

```bash
# Place test APK/IPA files in mobile-apps/
cp your-app.apk mobile-apps/

# Run manual scan
python scripts/mobsf_scanner.py --input-file <(echo "mobile-apps/your-app.apk") --output-dir scan-results

# Parse results
python src/parsers/mobsf_parser.py --input-dir scan-results --output parsed-results.json

# Map to MASVS
python src/parsers/masvs_mapper.py --input parsed-results.json --output masvs-mapped.json

# Create Jira issues
python src/jira-integration/jira_client.py --input masvs-mapped.json --attach-reports scan-results

# Generate report
python scripts/generate_report.py --input masvs-mapped.json --output security-report.html
```

## CI/CD Integration

### GitHub Actions Workflow

The platform automatically triggers on:
- Push of APK/IPA files
- Pull requests with mobile app changes
- Manual workflow dispatch

### Workflow Steps:
1. **Setup**: Start MobSF container
2. **Scan**: Run security analysis
3. **Parse**: Extract and structure findings
4. **Map**: Apply OWASP MASVS mapping
5. **Report**: Create Jira issues and reports
6. **Archive**: Store results as artifacts

## Directory Structure

```
mobile-security-platform/
├── .github/workflows/          # GitHub Actions
├── src/
│   ├── parsers/               # Result parsers
│   └── jira-integration/      # Jira client
├── scripts/                   # Utility scripts
├── docker/                    # Docker configuration
├── configs/                   # Configuration files
├── docs/                      # Documentation
├── mobile-apps/              # App files to scan
└── scan-results/             # Scan outputs
```

## Configuration

### Security Configuration (`configs/security-config.yml`)

- MobSF settings
- Jira field mappings
- MASVS compliance thresholds
- Notification preferences

### Environment Variables

See `.env.example` for all available configuration options.

## Monitoring

### Scan Results
- Results stored in `scan-results/`
- Artifacts available in GitHub Actions
- Reports generated in HTML/JSON formats

### Jira Integration
- High/Critical findings → Individual issues
- Medium/Low findings → Summary issues
- PDF reports attached automatically

### Compliance Tracking
- OWASP MASVS compliance scores
- Category-wise compliance breakdown
- Trend analysis over time

## Troubleshooting

### Common Issues

1. **MobSF Connection Failed**
   ```bash
   # Check MobSF status
   docker logs mobsf-container
   curl http://localhost:8000
   ```

2. **Jira Authentication Failed**
   ```bash
   # Test Jira connection
   curl -u username:api_token https://your-domain.atlassian.net/rest/api/3/myself
   ```

3. **No APK/IPA Files Found**
   ```bash
   # Check file permissions and paths
   find . -name "*.apk" -o -name "*.ipa"
   ```

### Debug Mode

Enable debug logging:
```bash
export DEBUG=1
python scripts/mobsf_scanner.py --input-file app_files.txt --output-dir ./scan-results
```

## Security Considerations

- Store API tokens securely in GitHub Secrets
- Use least-privilege Jira permissions
- Regularly rotate API keys
- Monitor scan results for sensitive data exposure
- Implement network security for MobSF instance

## Support

For issues and questions:
1. Check the troubleshooting section
2. Review GitHub Actions logs
3. Consult MobSF documentation
4. Check OWASP MASVS guidelines