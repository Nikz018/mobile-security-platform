# Mobile Application Security Platform

A comprehensive platform to enhance mobile application security throughout the development lifecycle by integrating automated security testing with MobSF, OWASP MASVS compliance, and Jira integration.

## Features

- 🔒 Automated security scanning with MobSF
- 🔄 CI/CD integration via GitHub Actions
- 📊 OWASP MASVS compliance mapping
- 🎫 Automatic Jira ticket creation
- 📈 Security metrics and reporting
- 🐳 Docker-based deployment

## Architecture

```
┌─────────────────┐    ┌─────────────────┐    ┌─────────────────┐
│   GitHub Repo   │───▶│  GitHub Actions │───▶│   MobSF Docker  │
└─────────────────┘    └─────────────────┘    └─────────────────┘
                                │                        │
                                ▼                        ▼
┌─────────────────┐    ┌─────────────────┐    ┌─────────────────┐
│   Jira Issues   │◀───│  Result Parser  │◀───│   Scan Results  │
└─────────────────┘    └─────────────────┘    └─────────────────┘
```

## Workflow

1. **Trigger**: Push APK/IPA files to repository
2. **Scan**: GitHub Actions pulls MobSF Docker image and runs security scan
3. **Parse**: Extract and map results to OWASP MASVS categories
4. **Report**: Create Jira tickets with findings and attach reports
5. **Monitor**: Track security metrics and compliance status

## Quick Start

1. Clone the repository
2. Configure environment variables
3. Set up Jira integration
4. Push mobile app files to trigger scan

## Configuration

See `configs/` directory for detailed configuration options.