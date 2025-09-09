# AI Root Shield

[![Gem Version](https://badge.fury.io/rb/ai_root_shield.svg)](https://badge.fury.io/rb/ai_root_shield)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Ruby](https://img.shields.io/badge/ruby-%23CC342D.svg?style=flat&logo=ruby&logoColor=white)](https://www.ruby-lang.org/)
[![Security](https://img.shields.io/badge/security-first-green.svg)](https://github.com/ahmetxhero/ai-root-shield)

> **Created by [Ahmet KAHRAMAN](https://ahmetxhero.web.app)** - Mobile Developer & Cyber Security Expert  
> *"Security first, innovation always"* 🛡️

An AI-powered Ruby library that performs comprehensive on-device compromise detection for mobile applications without requiring a backend. Protects against root/jailbreak, emulators, hooking frameworks, and provides behavioral risk analysis.

## 🚀 Features

- **Root & Jailbreak Detection**: Detects binaries, file system anomalies, SELinux states (Android), DYLD injections (iOS), and system property manipulation
- **Emulator/Simulator Detection**: Identifies QEMU drivers, missing baseband, sensor entropy anomalies, and virtualized environments
- **Hooking & Instrumentation Detection**: Flags Frida gadgets, Magisk modules, Xposed frameworks, method swizzling, and debugger attachments
- **Repackaging & Integrity Checks**: Validates code signatures, DEX hashes, app bundle integrity, and tamper indicators
- **Network Security Analysis**: Provides TLS pinning helpers and detects custom CA injections or MITM proxies
- **AI Behavioral Analysis**: Ready for lightweight ONNX model integration for behavioral risk scoring
- **Offline & Privacy-Preserving**: Works fully offline, requires no cloud connectivity, and collects no PII

## 📦 Installation

Add this line to your application's Gemfile:

```ruby
gem 'ai_root_shield'
```

And then execute:

```bash
$ bundle install
```

Or install it yourself as:

```bash
$ gem install ai_root_shield
```

## 🔧 Usage

### Basic Usage

```ruby
require "ai_root_shield"

# Scan device using device logs
result = AiRootShield.scan_device("device_logs/sample.json")

puts result[:risk_score]  # => 87
puts result[:factors]     # => ["ROOT_SU_FOUND", "FRIDA_GADGET", "TLS_UNPINNED"]
```

### Advanced Configuration

```ruby
# Custom configuration
config = {
  enable_root_detection: true,
  enable_emulator_detection: true,
  enable_hooking_detection: true,
  enable_integrity_checks: true,
  enable_network_analysis: true,
  risk_threshold: 70
}

result = AiRootShield.scan_device_with_config("device_logs/sample.json", config)

# Get risk level description
risk_level = AiRootShield::RiskCalculator.risk_level_description(result[:risk_score])
puts risk_level  # => "HIGH" or "CRITICAL"

# Get recommended actions
actions = AiRootShield::RiskCalculator.recommended_actions(result[:factors])
actions.each { |action| puts "→ #{action}" }
```

### CLI Usage

The gem includes a command-line interface:

```bash
# Basic scan
$ ai_root_shield device_logs/sample.json

# With options
$ ai_root_shield --format text --threshold 60 device_logs/sample.json

# Disable specific checks
$ ai_root_shield --no-emulator --no-network device_logs/sample.json

# Get help
$ ai_root_shield --help
```

## 📊 Risk Scoring

The library provides a comprehensive risk score (0-100) based on detected security factors:

- **0-20**: LOW - Minimal security concerns
- **21-40**: MEDIUM - Some security issues detected
- **41-70**: HIGH - Significant security threats present
- **71-100**: CRITICAL - Severe compromise indicators

### Risk Factors

| Category | Examples | Risk Weight |
|----------|----------|-------------|
| Root/Jailbreak | `ROOT_SU_FOUND`, `JAILBREAK_CYDIA` | High (15-25) |
| Emulator | `EMULATOR_QEMU`, `MISSING_BASEBAND` | Medium-High (10-20) |
| Hooking | `FRIDA_GADGET`, `XPOSED_FRAMEWORK` | High (18-25) |
| Integrity | `REPACKAGED_APP`, `DEX_TAMPERED` | Medium (10-18) |
| Network | `TLS_UNPINNED`, `MITM_PROXY_DETECTED` | Medium (8-18) |

## 📋 Device Log Format

The library expects device logs in JSON format with the following structure:

```json
{
  "platform": "android",
  "system_info": {
    "os_version": "Android 11",
    "kernel_version": "4.19.95-g0123456789ab",
    "build_fingerprint": "google/flame/flame:11/RQ3A.210905.001/7511028:user/release-keys",
    "bootloader_status": "unlocked",
    "selinux_status": "enforcing"
  },
  "installed_packages": [
    {
      "name": "com.example.app",
      "signature": "release-keys"
    }
  ],
  "file_system": {
    "suspicious_files": ["/system/bin/su"],
    "system_binaries": ["/system/bin/sh"],
    "writable_system_dirs": []
  },
  "running_processes": [
    {
      "name": "system_server",
      "pid": 123
    }
  ],
  "network": {
    "proxy_settings": {"enabled": false},
    "vpn_active": false,
    "certificates": []
  },
  "hardware": {
    "device_model": "Pixel 4",
    "manufacturer": "Google",
    "sensors": ["accelerometer", "gyroscope"]
  }
}
```

See the `examples/device_logs/` directory for complete examples.

## 🛡️ Security Checks

### Root/Jailbreak Detection
- Su binary presence (`/system/bin/su`, `/system/xbin/su`)
- Root management apps (SuperSU, Magisk, Superuser)
- Jailbreak files (`/Applications/Cydia.app`, MobileSubstrate)
- SELinux status (permissive/disabled)
- Bootloader unlock status
- Custom ROM indicators

### Emulator/Simulator Detection
- QEMU indicators (`/dev/qemu_pipe`, goldfish kernel)
- Emulator packages (Genymotion, BlueStacks, Nox)
- Missing hardware components (baseband, sensors)
- Generic device identifiers
- Virtualization processes

### Hooking/Instrumentation Detection
- Frida framework (`frida-server`, `libfrida-gadget.so`)
- Xposed framework (`XposedBridge.jar`, Xposed installer)
- Cydia Substrate (`MobileSubstrate`, `libsubstrate.dylib`)
- Magisk modules and hiding mechanisms
- Debugging tools (gdb, lldb, strace)

### Integrity Checks
- Application signature validation
- Debug certificate detection
- Repackaging indicators (test-keys, unsigned)
- DEX file tampering (Android)
- Bundle modification (iOS)
- Code injection detection

### Network Security Analysis
- TLS configuration and certificate pinning
- Custom CA certificate installation
- Proxy configuration detection
- MITM tool presence (Burp Suite, Charles Proxy)
- VPN analysis for suspicious patterns

## 🗺️ Roadmap

- **v0.1** ✅ Static root/jailbreak checks
- **v0.2** ✅ Emulator/simulator detection + TLS pinning helper
- **v0.3** 🔄 AI behavioral model (ONNX inference)
- **v0.4** 📋 Enhanced hooking/instrumentation detection
- **v1.0** 🎯 Full compromise detection with comprehensive risk scoring

## 🤝 Contributing

Bug reports and pull requests are welcome on GitHub at https://github.com/ai-root-shield/ai-root-shield.

1. Fork the repository
2. Create your feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -am 'Add some amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

## 📄 License

The gem is available as open source under the terms of the [MIT License](https://opensource.org/licenses/MIT).

## 🎯 Use Cases

### Financial Services
- Mobile banking applications
- Payment processing apps
- Cryptocurrency wallets
- Trading platforms

### Healthcare
- Electronic health records
- Telemedicine applications
- Medical device interfaces
- Patient data management

### Government & Defense
- Secure communication apps
- Identity verification systems
- Classified information access
- Military applications

### Enterprise Security
- Corporate mobile applications
- VPN clients
- Secure document viewers
- Enterprise resource planning

## 🔬 Technical Details

### Architecture
- Modular analyzer system for extensibility
- Risk calculation engine with weighted factors
- Offline-first design for privacy and performance
- Cross-platform support (Android/iOS)

### Performance
- Lightweight footprint (~2MB)
- Fast scanning (typically <100ms)
- No network dependencies
- Minimal memory usage

### Privacy
- No data collection or transmission
- All processing happens locally
- No user identification or tracking
- Transparent open-source implementation

## 📞 Support

For questions, issues, or feature requests:
- GitHub Issues: [Report a bug or request a feature](https://github.com/ahmetxhero/ai-root-shield/issues)
- Documentation: [Wiki](https://github.com/ahmetxhero/ai-root-shield/wiki)
- Security Issues: Please email ahmetxhero@gmail.com

## 👨‍💻 About the Author

**Ahmet KAHRAMAN** is a Mobile Developer & Cyber Security Expert with 10+ years of experience in Public Sector IT.

- 🌐 **Website**: [ahmetxhero.web.app](https://ahmetxhero.web.app)
- 🎥 **YouTube**: [@ahmetxhero](https://youtube.com/@ahmetxhero)
- 💼 **LinkedIn**: [linkedin.com/in/ahmetxhero](https://linkedin.com/in/ahmetxhero)
- 🐤 **Twitter**: [@ahmetxhero](https://x.com/ahmetxhero)
- 📧 **Email**: ahmetxhero@gmail.com
- 🏠 **Location**: Ankara, Turkey 🇹🇷

**Education & Expertise:**
- Master's Degree in Forensic Informatics (Gazi University)
- Certified Ethical Hacker (CEH)
- Digital Forensics Expert
- Mobile Development (iOS, Android, Flutter)
- Cybersecurity & Penetration Testing

---

**AI Root Shield** - Protecting mobile applications from compromise, one device at a time. 🛡️

---

<div align="center">
  <strong>Built with ❤️ by <a href="https://ahmetxhero.web.app">Ahmet KAHRAMAN</a></strong><br>
  <em>Mobile Developer & Cyber Security Expert</em><br><br>
  
  [![YouTube](https://img.shields.io/badge/YouTube-FF0000?style=for-the-badge&logo=youtube&logoColor=white)](https://youtube.com/@ahmetxhero)
  [![LinkedIn](https://img.shields.io/badge/LinkedIn-0077B5?style=for-the-badge&logo=linkedin&logoColor=white)](https://linkedin.com/in/ahmetxhero)
  [![Twitter](https://img.shields.io/badge/Twitter-1DA1F2?style=for-the-badge&logo=twitter&logoColor=white)](https://x.com/ahmetxhero)
  [![Website](https://img.shields.io/badge/Website-4285F4?style=for-the-badge&logo=google-chrome&logoColor=white)](https://ahmetxhero.web.app)
</div>
