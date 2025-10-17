# Mobile Apps Directory

Place your APK and IPA files here for security scanning.

## Supported File Types
- `.apk` - Android application packages
- `.ipa` - iOS application packages

## File Organization

```
mobile-apps/
├── android/
│   ├── production/
│   │   └── app-release.apk
│   └── staging/
│       └── app-debug.apk
├── ios/
│   ├── production/
│   │   └── MyApp.ipa
│   └── staging/
│       └── MyApp-staging.ipa
└── README.md
```

## Automatic Scanning

Files placed in this directory will be automatically scanned when:
1. Pushed to the repository
2. Pull request is created
3. Manual workflow is triggered

## File Naming Conventions

For better organization and reporting:
- Include version numbers: `MyApp-v1.2.3.apk`
- Include build type: `MyApp-release.apk`, `MyApp-debug.apk`
- Use consistent naming: `[AppName]-[Version]-[BuildType].[ext]`

## Security Notes

- Do not commit production signing keys
- Ensure test apps don't contain real user data
- Review scan results before sharing
- Remove sensitive configuration from test builds