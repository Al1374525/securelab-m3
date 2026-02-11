# SecureLab M3 — User Guide

> **Version 2.0.0** · Security Research & Educational Framework
>
> ⚠️ **This framework is for authorized security testing and education only.**
> Before using SecureLab on any target, you **must** have written authorization
> from the system owner. See [Security Policy](security-policy.md).

---

## Table of Contents

1. [Introduction](#introduction)
2. [Prerequisites](#prerequisites)
3. [Installation](#installation)
4. [Project Structure](#project-structure)
5. [Configuration](#configuration)
6. [Quick Start](#quick-start)
7. [Running Exploits](#running-exploits)
   - [Web Exploits](#web-exploits)
   - [Network Exploits](#network-exploits)
   - [System Exploits](#system-exploits)
8. [Payload Generation](#payload-generation)
9. [Encoding & Obfuscation](#encoding--obfuscation)
10. [Input Validation](#input-validation)
11. [Interpreting Results](#interpreting-results)
12. [Reporting](#reporting)
13. [Running Tests](#running-tests)
14. [Troubleshooting](#troubleshooting)
15. [Further Reading](#further-reading)

---

## Introduction

SecureLab M3 is a modular security testing framework built in Python for
educational and authorized research purposes. It provides:

- **14+ exploit modules** covering web, network, and system vulnerabilities
- **19 payload types** (XSS, SQLi, command injection, CSRF, XXE, SSTI, …)
- **29 encoding schemes** with WAF-bypass generation
- **Multi-layer input validation** with threat detection and risk scoring
- **Structured results** with evidence collection and remediation guidance

Every exploit inherits from a common `BaseExploit` class that enforces
input validation, rate limiting, safe logging, and a consistent
results format — so you can focus on the testing methodology rather
than boilerplate.

---

## Prerequisites

| Requirement | Minimum Version | Notes |
|-------------|-----------------|-------|
| Python | 3.10+ | 3.11 or 3.12 recommended |
| pip | 22.0+ | Or any PEP 517 installer |
| Git | 2.30+ | For cloning the repository |
| OS | Linux / macOS / WSL2 | Native Windows works but is less tested |

Optional (for specific modules):

- **nmap** — used by the `PortScanner` and `ServiceEnumerator` modules
- **Docker** — for running vulnerable test targets (DVWA, Juice Shop, etc.)

---

## Installation

### 1. Clone the Repository

```bash
git clone <repository-url> securelab-m3
cd securelab-m3
```

### 2. Create a Virtual Environment

```bash
python3 -m venv .venv
source .venv/bin/activate        # Linux / macOS
# .venv\Scripts\activate         # Windows
```

### 3. Install Dependencies

```bash
# Core dependencies
pip install -r requirements/base.txt

# Development & testing (optional but recommended)
pip install -r requirements/dev.txt
pip install -r requirements/test.txt
```

### 4. Verify the Installation

```bash
python -c "from exploits.common import BaseExploit, PayloadGenerator; print('SecureLab M3 ready')"
```

If that prints `SecureLab M3 ready` without errors, you're good to go.

### 5. (Optional) Set Up a Test Target

For safe, legal testing use a deliberately vulnerable application:

```bash
# OWASP Juice Shop
docker run -d -p 3000:3000 bkimminich/juice-shop

# DVWA
docker run -d -p 8080:80 vulnerables/web-dvwa
```

---

## Project Structure

```
securelab-m3/
├── config/
│   ├── settings.py              # SecurityConfig, LoggingConfig, etc.
│   └── target_configs/          # Per-target JSON configurations
├── exploits/
│   ├── common/                  # Shared framework
│   │   ├── base_exploit.py      # BaseExploit ABC
│   │   ├── payload_generator.py # PayloadGenerator (19 types)
│   │   ├── encoder.py           # PayloadEncoder (29 encodings)
│   │   ├── validation.py        # InputValidator + ThreatPatterns
│   │   ├── utils.py             # HttpHelper, SecurityUtils, etc.
│   │   ├── target_manager.py    # Target configuration loader
│   │   └── framework_integration.py
│   ├── web/                     # Web exploit modules
│   │   ├── xss/                 # ReflectedXSS, StoredXSS, DomXSS
│   │   ├── sqli/                # UnionBased, Blind, TimeBased SQLi
│   │   ├── csrf/                # CSRFBypass
│   │   └── file_upload/         # ArbitraryUpload, ExtensionBypass
│   ├── network/                 # PortScanner, ServiceEnumerator, ProtocolFuzzer
│   └── system/                  # PrivilegeEscalation, Persistence, LateralMovement
├── tests/
│   ├── unit/                    # Unit tests
│   ├── integration/             # Integration tests
│   └── security/                # Security-focused tests
├── docs/                        # Documentation (you are here)
├── requirements/                # Dependency files
├── run_tests.py                 # Test runner
└── LICENSE
```

---

## Configuration

### Environment Variables

SecureLab reads configuration from environment variables prefixed with
`SECURELAB_`. Set these before running any exploit:

| Variable | Default | Description |
|----------|---------|-------------|
| `SECURELAB_ENV` | `development` | Environment: `development`, `testing`, `production` |
| `SECURELAB_MAX_TIMEOUT` | `300` | Maximum request timeout in seconds (cap: 600) |
| `SECURELAB_RATE_LIMIT_DELAY` | `1.0` | Seconds between requests |
| `SECURELAB_ENABLE_SANDBOXING` | `true` | Enable safe execution sandboxing |
| `SECURELAB_LOG_LEVEL` | `INFO` | Log verbosity: `DEBUG`, `INFO`, `WARNING`, `ERROR` |
| `SECURELAB_LOG_DIRECTORY` | `logs` | Where log files are written |

Example:

```bash
export SECURELAB_ENV=testing
export SECURELAB_LOG_LEVEL=DEBUG
export SECURELAB_RATE_LIMIT_DELAY=0.5
```

### Configuration File

You can also use a JSON configuration file:

```json
{
  "security": {
    "max_payload_length": 10000,
    "default_timeout": 30,
    "rate_limit_delay": 1.0,
    "enable_sandboxing": true
  },
  "logging": {
    "default_level": "INFO",
    "log_directory": "logs"
  },
  "exploits": {
    "default_max_attempts": 10,
    "verify_ssl": false,
    "generate_reports": true,
    "report_formats": ["html", "json"]
  }
}
```

Load it programmatically:

```python
from config.settings import get_config

config = get_config(config_file="config/testing.json", environment="testing")
```

### Target Configuration

Place target-specific JSON files in `config/target_configs/`:

```json
// config/target_configs/web_targets.json
{
  "juice_shop": {
    "base_url": "http://localhost:3000",
    "target_type": "web",
    "waf_type": "none",
    "protection_level": "low",
    "bypass_techniques": []
  }
}
```

---

## Quick Start

Here's the fastest way to run your first exploit:

```python
#!/usr/bin/env python3
"""Quick start example — Reflected XSS scan."""

import sys
from pathlib import Path

# Ensure project root is on the path
sys.path.insert(0, str(Path(__file__).parent))

from exploits.web.xss.reflected_xss import ReflectedXSS

# 1. Define the target (must be a system you own or have permission to test)
target_config = {
    "target_url": "http://localhost:3000/search",
    "target_type": "web",
    "timeout": 30
}

# 2. Set options
options = {
    "max_attempts": 20,
    "delay_time": 0.5,
    "verbose": True,
    "verify_ssl": False,
    "allow_private_targets": True   # Required for localhost
}

# 3. Run the exploit
exploit = ReflectedXSS(target_config, options)
results = exploit.run()

# 4. Check results
vuln_found = results["results"]["vulnerability_found"]
risk_level = results["results"]["risk_level"]

print(f"Vulnerability found: {vuln_found}")
print(f"Risk level: {risk_level}")

# 5. Review evidence and recommendations
for item in results["results"].get("evidence", []):
    print(f"  Evidence [{item['type']}]: {item['description']}")

for rec in results["results"].get("recommendations", []):
    if isinstance(rec, dict):
        print(f"  Recommendation [{rec['priority']}]: {rec['recommendation']}")
    else:
        print(f"  Recommendation: {rec}")
```

Save as `quickstart.py` and run:

```bash
python quickstart.py
```

---

## Running Exploits

Every exploit follows the same three-step pattern:

1. **Instantiate** with `target_config` and optional `options`
2. **Call `.run()`** — this validates the target, executes the test, and cleans up
3. **Inspect the results** dictionary

### Web Exploits

#### Cross-Site Scripting (XSS)

```python
from exploits.web.xss.reflected_xss import ReflectedXSS
from exploits.web.xss.stored_xss import StoredXSS
from exploits.web.xss.dom_xss import DomXSS

target = {"target_url": "http://target.example.com/search", "target_type": "web"}

# Reflected XSS — tests parameter reflection in responses
reflected = ReflectedXSS(target, {"max_attempts": 50, "delay_time": 0.5})
results = reflected.run()

# Stored XSS — tests persistent payload injection (forms, comments, etc.)
stored = StoredXSS(target, {"max_attempts": 30})
results = stored.run()

# DOM-based XSS — tests client-side JS source/sink patterns
dom = DomXSS(target, {"max_attempts": 30})
results = dom.run()
```

#### SQL Injection

```python
from exploits.web.sqli.union_based_sqli import UnionBasedSQLInjection
from exploits.web.sqli.blind_sqli import BlindSQLInjection
from exploits.web.sqli.time_based_sqli import TimeBasedSQLInjection

target = {"target_url": "http://target.example.com/product?id=1", "target_type": "web"}

# Union-based — direct data extraction via UNION SELECT
union = UnionBasedSQLInjection(target, {"max_attempts": 100})
results = union.run()

# Boolean-based blind — infer data by true/false response differences
blind = BlindSQLInjection(target, {"max_attempts": 200})
results = blind.run()

# Time-based blind — infer data by measuring response delays
timed = TimeBasedSQLInjection(target, {"max_attempts": 50})
results = timed.run()
```

#### CSRF

```python
from exploits.web.csrf.csrf_bypass import CSRFBypass

target = {"target_url": "http://target.example.com/settings", "target_type": "web"}
csrf = CSRFBypass(target)
results = csrf.run()
```

#### File Upload

```python
from exploits.web.file_upload.arbitrary_upload import ArbitraryUpload
from exploits.web.file_upload.extension_bypass import ExtensionBypass

target = {"target_url": "http://target.example.com/upload", "target_type": "web"}

upload = ArbitraryUpload(target)
results = upload.run()

ext_bypass = ExtensionBypass(target)
results = ext_bypass.run()
```

### Network Exploits

```python
from exploits.network.port_scanning import PortScanner
from exploits.network.service_enumeration import ServiceEnumerator
from exploits.network.protocol_fuzzing import ProtocolFuzzer

target = {"target_url": "http://target.example.com", "target_type": "network"}

# Port scanning — TCP connect scan with service detection
scanner = PortScanner(target, {"max_attempts": 1000})
results = scanner.run()

# Service enumeration — version detection, banner grabbing, SSL analysis
enumerator = ServiceEnumerator(target)
results = enumerator.run()

# Protocol fuzzing — mutation-based fuzzing against discovered services
fuzzer = ProtocolFuzzer(target)
results = fuzzer.run()
```

### System Exploits

```python
from exploits.system.privilege_escalation import PrivilegeEscalation
from exploits.system.persistence import Persistence
from exploits.system.lateral_movement import LateralMovement

target = {"target_url": "http://target.example.com", "target_type": "system"}

# Privilege escalation — SUID binaries, sudo misconfigs, kernel checks
privesc = PrivilegeEscalation(target)
results = privesc.run()

# Persistence — cron jobs, systemd services, shell profiles, SSH keys
persist = Persistence(target)
results = persist.run()

# Lateral movement — network shares, SSH key reuse, trust relationships
lateral = LateralMovement(target)
results = lateral.run()
```

---

## Payload Generation

The `PayloadGenerator` provides pre-built payload libraries and
customization tools for all 19 payload types.

### Basic Usage

```python
from exploits.common import PayloadGenerator, PayloadConfig, PayloadType, PayloadEncoding

gen = PayloadGenerator()

# Generate a single XSS payload
config = PayloadConfig(
    payload_type=PayloadType.XSS_BASIC,
    encoding=PayloadEncoding.URL,
    target_parameter="search",
    randomize=True
)
payload = gen.generate_payload(config)
print(payload)
```

### Generate Multiple Variants

```python
config = PayloadConfig(
    payload_type=PayloadType.SQLI_UNION,
    bypass_filters=True
)
payloads = gen.generate_multiple_payloads(config, count=20)
for p in payloads:
    print(p)
```

### Target-Specific Payloads

```python
target_config = {
    "target_type": "web",
    "waf_type": "cloudflare",
    "protection_level": "high",
    "base_url": "https://target.example.com"
}

config = PayloadConfig(payload_type=PayloadType.XSS_REFLECTED)
payload = gen.generate_target_specific_payload(config, target_config)
```

### Generate a Full Payload Suite

```python
suite = gen.generate_payload_suite(
    target_config={"target_type": "web"},
    payload_types=[PayloadType.XSS_BASIC, PayloadType.SQLI_UNION, PayloadType.CSRF]
)

for ptype, payloads in suite.items():
    print(f"\n{ptype}: {len(payloads)} payloads")
```

### Convenience Functions

```python
from exploits.common import generate_xss_payload, generate_sqli_payload, generate_command_injection_payload

xss = generate_xss_payload(target_param="q", encoding=PayloadEncoding.URL)
sqli = generate_sqli_payload(injection_type="union", target_param="id")
cmd = generate_command_injection_payload(target_param="host")
```

---

## Encoding & Obfuscation

The `PayloadEncoder` supports 29 encoding types and WAF-specific bypass
strategies.

### Single Encoding

```python
from exploits.common.encoder import PayloadEncoder, EncodingConfig, EncodingType

encoder = PayloadEncoder()

config = EncodingConfig(
    encoding_type=EncodingType.URL,
    randomize=True,
    bypass_level=2
)
encoded = encoder.encode("<script>alert(1)</script>", config)
```

### Encoding Chains

Layer multiple encodings for advanced evasion:

```python
from exploits.common.encoder import EncoderChain, EncodingType

chain = EncoderChain()
chain.add_encoding(EncodingType.MIXED_CASE)
chain.add_encoding(EncodingType.URL)
chain.add_encoding(EncodingType.BASE64)

result = chain.encode_chain("<script>alert('XSS')</script>")
```

### WAF Bypass Generation

```python
bypass = encoder.create_bypass_payload(
    "<script>alert(1)</script>",
    target_waf="cloudflare"    # modsecurity, aws_waf, akamai, imperva, generic
)
```

### Encoding Analysis

```python
analysis = encoder.analyze_encoding_effectiveness(
    original="<script>alert(1)</script>",
    encoded=encoded,
    encoding_type=EncodingType.URL
)
print(f"Size ratio: {analysis['size_ratio']}")
print(f"Bypass potential: {analysis['bypass_potential']}")
```

---

## Input Validation

Use the validation system to analyze inputs for threats before
processing them.

### Basic Validation

```python
from exploits.common.validation import InputValidator, ValidationRule, InputType, ValidationLevel

validator = InputValidator()

rule = ValidationRule(
    input_type=InputType.URL,
    level=ValidationLevel.STRICT,
    max_length=2048
)

result = validator.validate("https://example.com/test?q=<script>", rule)
print(f"Valid: {result.is_valid}")
print(f"Threats: {result.detected_threats}")
print(f"Risk: {result.risk_level}")
```

### Batch Validation with Threat Scoring

```python
inputs = {
    "url": "https://example.com/search?q=' OR 1=1--",
    "username": "<script>alert(1)</script>",
    "comment": "{{7*7}}"
}

report = validator.batch_validate_with_ml_scoring(inputs)
print(f"Overall risk: {report['risk_category']}")
print(f"Score: {report['overall_score']}/100")
```

### Convenience Functions

```python
from exploits.common import validate_url, validate_email, validate_sql_input, validate_web_input

url_ok = validate_url("https://example.com")
sql_result = validate_sql_input("'; DROP TABLE users;--")
web_result = validate_web_input("<img src=x onerror=alert(1)>")
```

---

## Interpreting Results

Every exploit's `.run()` method returns a standardized dictionary.
Understanding its structure is key to using SecureLab effectively.

### Result Structure

```python
{
    "exploit_info": {
        "name": "ReflectedXSS",
        "description": "Detects and exploits reflected XSS vulnerabilities",
        "severity": "MEDIUM",
        "references": ["CWE-79", "OWASP A03:2021"]
    },
    "execution_info": {
        "start_time": "2025-01-15T10:30:00.000000",
        "end_time": "2025-01-15T10:30:45.000000",
        "duration": 45.0,
        "target_config": { ... },
        "options": { ... }
    },
    "results": {
        "success": true,
        "vulnerability_found": true,
        "risk_level": "MEDIUM",
        "evidence": [ ... ],
        "recommendations": [ ... ]
    },
    "execution_log": [
        {
            "timestamp": "2025-01-15T10:30:00.000000",
            "step": "Start",
            "details": "Beginning execution of ReflectedXSS"
        },
        ...
    ]
}
```

### Key Fields

| Field | Type | Meaning |
|-------|------|---------|
| `results.success` | `bool` | Whether the exploit ran without errors |
| `results.vulnerability_found` | `bool` | Whether a vulnerability was confirmed |
| `results.risk_level` | `str` | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, or `NONE` |
| `results.evidence` | `list` | Timestamped proof of findings |
| `results.recommendations` | `list` | Remediation guidance |
| `execution_log` | `list` | Full audit trail of every step |

### Risk Level Interpretation

| Level | Meaning | Typical Action |
|-------|---------|----------------|
| **CRITICAL** | Immediate exploitation possible, full system compromise | Fix immediately, escalate to security team |
| **HIGH** | Significant vulnerability, data exposure likely | Fix within 24–48 hours |
| **MEDIUM** | Exploitable under specific conditions | Schedule fix within the current sprint |
| **LOW** | Minor issue, limited impact | Add to backlog, fix opportunistically |
| **NONE** | No vulnerability detected | Document as tested; re-test periodically |

### Evidence Items

Each evidence entry contains:

```python
{
    "type": "vulnerability",       # request, response, error, vulnerability
    "timestamp": "2025-01-15T10:30:22.000000",
    "data": { ... },               # Type-specific evidence data
    "description": "XSS reflected in search parameter"
}
```

### Working with Results Programmatically

```python
results = exploit.run()

# Quick pass/fail check
if results["results"]["vulnerability_found"]:
    print(f"⚠️  {results['exploit_info']['name']}: "
          f"{results['results']['risk_level']} risk")

    # Iterate evidence
    for ev in results["results"]["evidence"]:
        print(f"  [{ev['type']}] {ev['description']}")

    # Print recommendations
    for rec in results["results"]["recommendations"]:
        if isinstance(rec, dict):
            print(f"  → [{rec['priority']}] {rec['recommendation']}")
        else:
            print(f"  → {rec}")
else:
    print(f"✅ {results['exploit_info']['name']}: No vulnerability found")

# Save to file
import json
with open("results.json", "w") as f:
    json.dump(results, f, indent=2, default=str)
```

---

## Reporting

### JSON Export

```python
import json

results = exploit.run()
with open("report.json", "w") as f:
    json.dump(results, f, indent=2, default=str)
```

### Multi-Exploit Report

Run several exploits and aggregate:

```python
all_results = []

exploits = [
    ReflectedXSS(target, options),
    UnionBasedSQLInjection(target, options),
    CSRFBypass(target, options),
]

for exploit in exploits:
    result = exploit.run()
    all_results.append(result)

# Summary
vulns = [r for r in all_results if r["results"]["vulnerability_found"]]
print(f"\nScan complete: {len(vulns)}/{len(all_results)} vulnerabilities found")

for r in vulns:
    info = r["exploit_info"]
    print(f"  [{info['severity']}] {info['name']}: {info['description']}")
```

### Execution Summary

For a lightweight status check without full results:

```python
exploit = ReflectedXSS(target, options)
exploit.run()
summary = exploit.get_execution_summary()
print(summary)
# {'exploit_name': 'ReflectedXSS', 'executed': True, 'duration': 12.5, ...}
```

---

## Running Tests

### Full Test Suite

```bash
python run_tests.py
```

### Unit Tests Only

```bash
python -m pytest tests/unit/ -v
```

### Security Tests

```bash
python -m pytest tests/security/ -v
```

### Integration Tests

```bash
python -m pytest tests/integration/ -v
```

### With Coverage

```bash
pip install pytest-cov
python -m pytest tests/ --cov=exploits --cov-report=html
open htmlcov/index.html
```

---

## Troubleshooting

### Common Issues

#### `ModuleNotFoundError: No module named 'exploits'`

Make sure you're running from the project root and it's on your Python path:

```bash
cd securelab-m3
export PYTHONPATH="$(pwd):$PYTHONPATH"
```

Or add this to the top of your script:

```python
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
```

#### `ValueError: Only HTTP and HTTPS URLs are allowed`

SecureLab rejects non-HTTP(S) URLs for safety. If you need to test other
protocols, use the network exploit modules directly.

#### `ValueError: Invalid or potentially dangerous URL`

By default, requests to `localhost` and private IP ranges are blocked.
Set `allow_private_targets: True` in your options:

```python
options = {"allow_private_targets": True}
```

#### `requests.exceptions.SSLError`

Disable SSL verification for self-signed certs (common in test environments):

```python
options = {"verify_ssl": False}
```

#### Rate limiting / slow execution

Reduce the delay between requests:

```python
options = {"delay_time": 0.2}   # Default is 1.0 second
```

#### `ValueError: Exploit 'severity' must be one of: [...]`

If writing a custom exploit, ensure you set the required class attributes:

```python
class MyExploit(BaseExploit):
    name = "MyExploit"
    description = "Description of the exploit"
    severity = "MEDIUM"   # CRITICAL, HIGH, MEDIUM, or LOW
    references = ["CWE-XX"]
```

---

## Further Reading

- [API Reference](api-reference.md) — Full class and method documentation
- [Security Policy](security-policy.md) — Responsible use guidelines
- [Testing Methodology](methodology.md) — OWASP-aligned testing methodology
- [OWASP Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)
- [OWASP Top 10 (2021)](https://owasp.org/Top10/)
- [MITRE ATT&CK](https://attack.mitre.org/)

---

*SecureLab M3 v2.0.0 · For educational and authorized security research only.*
