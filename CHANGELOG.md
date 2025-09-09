# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Enhanced hooking detection for iOS method swizzling
- Real-time threat monitoring capabilities
- Custom rule engine for security policies

## [0.4.0] - 2024-12-XX

### Added
- **Advanced Network Security** capabilities
- Certificate pinning helper with TLS public key pinning integration
- Advanced proxy detection (VPN, Tor, custom DNS, MITM appliance detection)
- Enterprise policy management with JSON-based customizable security rules
- Policy compliance validation and violation reporting
- Network security analysis integration
- Support for banking, enterprise, and development policy templates
- CLI support for network security features (`--enable-cert-pinning`, `--enable-proxy-detection`, `--policy`)

### Enhanced
- Comprehensive security status reporting across all components
- Enhanced CLI with network analysis options (`--target-ip`, `--target-url`)
- Policy-driven risk assessment and compliance checking
- Real-time network threat detection and reporting

### Technical
- Certificate chain validation and pin extraction
- Multi-layered proxy detection (Tor exit nodes, VPN services, MITM appliances)
- JSON policy definition with inheritance and merging
- Audit logging and compliance reporting
- Network analysis integration with existing risk calculation

## [0.3.0] - 2024-01-03

### Added
- 🛡️ **RASP Protection**: Runtime Application Self-Protection with real-time threat blocking
- 🛡️ **Anti-Debug Mechanisms**: Ptrace, GDB, LLDB detection and blocking
- 🛡️ **Anti-Tamper Protection**: Code integrity and memory patch detection
- 🛡️ **Dynamic Memory Protection**: Frida injection hook mitigation
- 🛡️ **Runtime Integrity Monitor**: Critical function hash validation
- 🛡️ **Real-Time Event Reporting**: Instant alerts for security violations
- CLI RASP support with `--enable-rasp` and `--rasp-time` options
- Comprehensive RASP test suite with 69 passing tests
- Process monitoring for debugger detection
- Memory map analysis for injection detection
- Code integrity hash validation
- Event callback system for real-time alerts

### Changed
- Enhanced CLI with RASP protection options
- Updated main library interface with RASP methods
- Improved error handling and protection status reporting

### Dependencies
- Added `fiddle` for low-level system interactions (Ruby standard library)

## [0.2.0] - 2024-01-02

### Added
- 🤖 **AI Behavioral Analysis**: ONNX-powered behavioral pattern analysis with anomaly detection
- 🤖 **ML-Based Emulator Detection**: Advanced machine learning techniques for emulator identification
- 🤖 **AI Confidence Scoring**: Confidence metrics integrated into risk assessment
- File access pattern analysis with entropy calculation
- Sensor data consistency validation
- Hardware fingerprinting with advanced characteristics
- Process behavior monitoring and analysis
- Network pattern analysis for anomaly detection
- Timing analysis for attack indicator detection
- System call entropy analysis
- Memory access pattern monitoring
- ONNX runtime integration with fallback to rule-based analysis
- AI confidence weighting in overall risk calculation
- Comprehensive behavioral analysis test suite

### Changed
- Updated risk calculator to incorporate AI confidence metrics
- Enhanced detector to support AI behavioral analysis
- Improved CLI with AI-specific configuration options
- Updated documentation with AI behavioral analysis features

### Dependencies
- Added `onnxruntime` for AI model inference
- Added `numo-narray` for numerical computations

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
