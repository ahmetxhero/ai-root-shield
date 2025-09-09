# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- AI behavioral analysis integration (ONNX model support)
- Enhanced hooking detection for iOS method swizzling
- Real-time threat monitoring capabilities
- Custom rule engine for security policies

## [0.1.0] - 2024-09-09

### Added
- Initial release of AI Root Shield
- Root/jailbreak detection for Android and iOS
- Emulator and simulator detection
- Hooking framework detection (Frida, Xposed, Substrate, Magisk)
- Application integrity and repackaging checks
- Network security analysis and MITM detection
- TLS configuration validation
- Comprehensive risk scoring system (0-100)
- CLI tool with multiple output formats
- Offline-first architecture with no data collection
- Cross-platform support (Android/iOS)
- Modular analyzer system for extensibility

### Security Checks
- **Root Detection**: Su binaries, root management apps, SELinux status, bootloader unlock
- **Jailbreak Detection**: Cydia, MobileSubstrate, jailbreak files and packages
- **Emulator Detection**: QEMU indicators, missing hardware, generic device models
- **Hooking Detection**: Frida gadgets, Xposed framework, debugging tools
- **Integrity Checks**: Code signatures, certificate validation, DEX/bundle tampering
- **Network Analysis**: Proxy detection, custom CAs, MITM tools, VPN analysis

### Risk Factors
- 50+ security indicators with weighted risk scoring
- Risk amplification for multiple high-risk factors
- Contextual recommendations based on detected threats
- Four-tier risk classification (LOW/MEDIUM/HIGH/CRITICAL)

### Documentation
- Comprehensive README with usage examples
- API documentation with risk factor explanations
- Device log format specification
- CLI usage guide and configuration options

### Testing
- Unit tests for all analyzer modules
- Integration tests for end-to-end scanning
- Example device logs for testing and demonstration
- RSpec test suite with comprehensive coverage
