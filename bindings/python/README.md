# AI Root Shield Python Bindings

Enterprise-grade mobile security analysis library for Python applications.

## Installation

### Prerequisites

First, install the AI Root Shield Ruby gem:

```bash
gem install ai_root_shield
```

Then install the Python bindings:

```bash
pip install ai-root-shield
```

Or install from source:

```bash
git clone https://github.com/ahmetxhero/ai-root-shield.git
cd ai-root-shield/bindings/python
pip install -e .
```

## Quick Start

```python
from ai_root_shield import AIRootShield, EnterprisePolicy, AlertManager

# Initialize AI Root Shield
ars = AIRootShield()

# Analyze device security
device_logs = {
    "device_info": {
        "platform": "Android",
        "version": "11",
        "model": "Pixel 5"
    },
    "security_checks": {
        "root_detected": False,
        "emulator_detected": False,
        "debugging_enabled": False
    }
}

result = ars.analyze_device(device_logs)
print(f"Risk Score: {result.risk_score}/100")
print(f"Security Factors: {result.factors}")
```

## Platform-Specific Analysis

### Android Analysis with SafetyNet

```python
# Android device analysis with SafetyNet integration
android_result = ars.analyze_android_device(
    device_logs,
    safetynet_api_key="your_api_key",
    package_name="com.example.app"
)

print(f"Android Risk Score: {android_result.risk_score}/100")
```

### iOS Analysis with Jailbreak Detection

```python
# iOS device analysis with advanced jailbreak detection
ios_logs = {
    "device_info": {
        "platform": "iOS",
        "version": "15.0",
        "model": "iPhone 13"
    },
    "jailbreak_indicators": {
        "cydia_detected": False,
        "suspicious_files": [],
        "url_schemes": []
    }
}

ios_result = ars.analyze_ios_device(ios_logs)
print(f"iOS Risk Score: {ios_result.risk_score}/100")
```

## Enterprise Policy Management

```python
# Initialize enterprise policy for fintech
policy = EnterprisePolicy('fintech')

# Evaluate compliance
compliance = policy.evaluate_compliance(result)
print(f"PCI DSS Compliant: {compliance['compliant']}")
print(f"Compliance Score: {compliance['compliance_score']}/100")

# Available industry types:
# - 'fintech' (PCI DSS, SOX, FFIEC)
# - 'healthcare' (HIPAA, HITECH, GDPR)
# - 'government' (FISMA, NIST 800-53, FedRAMP)
# - 'corporate' (ISO 27001, GDPR, CCPA)
```

## Alert Management

```python
# Initialize alert manager
alert_manager = AlertManager()

# Add notification channels
alert_manager.add_webhook_channel('https://your-webhook.com/alerts')
alert_manager.add_slack_channel('https://hooks.slack.com/your-webhook')

# Send security alerts
if result.risk_score > 50:
    alert_results = alert_manager.send_security_alert(result, 'warning')
    print(f"Alert sent: {alert_results}")

# Send compliance alerts
compliance_alerts = alert_manager.send_compliance_alert(compliance, 'fintech')
```

## CI/CD Integration

```python
# Run CI/CD security analysis
ci_results = ars.run_ci_cd_analysis(
    device_logs,
    artifacts_path='./security_artifacts'
)

print(f"CI/CD Status: {ci_results['pipeline_result']['result']}")
print(f"Tests Passed: {ci_results['summary']['passed']}")

# Generate CI configuration
github_config = ars.generate_ci_config('github')
print("GitHub Actions workflow generated")
```

## Advanced Features

### Unified Cross-Platform Reporting

```python
# Generate unified report for multiple platforms
unified_report = ars.generate_unified_report(
    android_results=android_result.__dict__,
    ios_results=ios_result.__dict__
)

print(f"Overall Security Score: {unified_report['executive_summary']['security_posture_score']}")
```

### Web Dashboard

```python
# Start web dashboard (runs in background)
dashboard_started = ars.start_dashboard(port=4567)
if dashboard_started:
    print("Dashboard available at: http://localhost:4567")
```

## API Reference

### AIRootShield Class

Main interface for security analysis.

#### Methods

- `analyze_device(device_logs, platform=None, config=None)` - General device analysis
- `analyze_android_device(device_logs, safetynet_api_key=None, package_name=None)` - Android-specific analysis
- `analyze_ios_device(device_logs)` - iOS-specific analysis
- `run_ci_cd_analysis(device_logs, artifacts_path)` - CI/CD security testing
- `generate_unified_report(android_results, ios_results)` - Cross-platform reporting
- `start_dashboard(port=4567)` - Start web dashboard
- `generate_ci_config(platform)` - Generate CI/CD configuration

### EnterprisePolicy Class

Enterprise policy management and compliance evaluation.

#### Methods

- `evaluate_compliance(analysis_result)` - Evaluate compliance against policy
- Industry types: `fintech`, `healthcare`, `government`, `corporate`

### AlertManager Class

Alert and notification management.

#### Methods

- `add_webhook_channel(url, headers=None)` - Add webhook notifications
- `add_slack_channel(webhook_url)` - Add Slack notifications
- `send_security_alert(analysis_result, severity)` - Send security alerts
- `send_compliance_alert(compliance_result, policy_type)` - Send compliance alerts

### Data Classes

#### AnalysisResult

```python
@dataclass
class AnalysisResult:
    risk_score: int
    factors: List[str]
    timestamp: str
    version: str
    platform: Optional[str] = None
    compliance: Optional[Dict] = None
    recommendations: Optional[List[str]] = None
```

#### PolicyConfig

```python
@dataclass
class PolicyConfig:
    industry_type: str
    compliance_frameworks: List[str]
    risk_thresholds: Dict[str, int]
    requirements: Dict[str, Dict]
```

## Error Handling

```python
try:
    result = ars.analyze_device(device_logs)
except RuntimeError as e:
    print(f"Analysis failed: {e}")
except Exception as e:
    print(f"Unexpected error: {e}")
```

## Examples

### Complete Enterprise Security Pipeline

```python
from ai_root_shield import AIRootShield, EnterprisePolicy, AlertManager

def enterprise_security_pipeline(device_logs, industry='fintech'):
    # Initialize components
    ars = AIRootShield()
    policy = EnterprisePolicy(industry)
    alerts = AlertManager()
    
    # Configure alerts
    alerts.add_webhook_channel('https://security.company.com/alerts')
    alerts.add_slack_channel('https://hooks.slack.com/security-channel')
    
    try:
        # Analyze device
        result = ars.analyze_device(device_logs)
        
        # Evaluate compliance
        compliance = policy.evaluate_compliance(result)
        
        # Send alerts if needed
        if result.risk_score > 70:
            alerts.send_security_alert(result, 'critical')
        
        if not compliance['compliant']:
            alerts.send_compliance_alert(compliance, industry)
        
        # Generate report
        return {
            'security_analysis': result,
            'compliance_status': compliance,
            'risk_level': 'HIGH' if result.risk_score > 70 else 'MEDIUM' if result.risk_score > 30 else 'LOW'
        }
        
    except Exception as e:
        alerts.send_security_alert({'error': str(e)}, 'emergency')
        raise

# Usage
pipeline_result = enterprise_security_pipeline(device_logs, 'healthcare')
```

## Requirements

- Python 3.7+
- AI Root Shield Ruby gem (>= 1.0.0)
- requests library
- Ruby runtime environment

## License

MIT License - see LICENSE file for details.

## Support

- GitHub Issues: https://github.com/ahmetxhero/ai-root-shield/issues
- Documentation: https://github.com/ahmetxhero/ai-root-shield
- Enterprise Support: contact@airootshield.com
