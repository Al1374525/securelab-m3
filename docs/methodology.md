# SecureLab M3 — Testing Methodology

> **Version 2.0.0** · Security Research & Educational Framework
>
> ⚠️ **For authorized security testing and education only.**
> Read [Security Policy](security-policy.md) before conducting any testing.

---

## Table of Contents

1. [Overview](#overview)
2. [Standards Alignment](#standards-alignment)
3. [Testing Lifecycle](#testing-lifecycle)
4. [Phase 1 — Planning & Reconnaissance](#phase-1--planning--reconnaissance)
5. [Phase 2 — Discovery & Enumeration](#phase-2--discovery--enumeration)
6. [Phase 3 — Vulnerability Assessment](#phase-3--vulnerability-assessment)
7. [Phase 4 — Exploitation & Validation](#phase-4--exploitation--validation)
8. [Phase 5 — Post-Exploitation Analysis](#phase-5--post-exploitation-analysis)
9. [Phase 6 — Reporting & Remediation](#phase-6--reporting--remediation)
10. [Evidence Collection](#evidence-collection)
11. [Risk Scoring](#risk-scoring)
12. [OWASP Top 10 Mapping](#owasp-top-10-mapping)
13. [MITRE ATT&CK Mapping](#mitre-attck-mapping)
14. [Testing Checklists](#testing-checklists)
15. [Appendix: SecureLab Module Reference by Phase](#appendix-securelab-module-reference-by-phase)

---

## Overview

This document describes the testing methodology used by SecureLab M3. It
provides a structured, repeatable process for identifying and validating
security vulnerabilities while maintaining ethical standards and
comprehensive evidence trails.

The methodology is designed to be:

- **Systematic** — Follow the same phases for every engagement
- **Evidence-based** — Every finding is backed by reproducible proof
- **Risk-aware** — Prioritize testing based on impact and likelihood
- **Non-destructive** — Prefer detection over exploitation
- **Standards-aligned** — Map to OWASP, PTES, NIST, and MITRE ATT&CK

---

## Standards Alignment

SecureLab M3's methodology draws from and maps to established security
testing frameworks:

| Standard | Coverage | How SecureLab Aligns |
|----------|----------|----------------------|
| **OWASP Testing Guide v4.2** | Web application security | Test categories map directly to OWASP test IDs |
| **OWASP Top 10 (2021)** | Critical web risks | Exploit modules cover all Top 10 categories |
| **PTES** | Penetration testing methodology | Phase structure follows PTES lifecycle |
| **NIST SP 800-115** | Technical security testing | Evidence and reporting standards |
| **MITRE ATT&CK** | Adversary tactics & techniques | Exploit modules reference ATT&CK technique IDs |
| **CWE/CVE** | Vulnerability classification | All findings reference CWE and relevant CVEs |
| **CVSS v3.1** | Vulnerability scoring | Risk scoring uses CVSS-aligned severity levels |

---

## Testing Lifecycle

```
┌──────────────────────────────────────────────────────────────┐
│                    TESTING LIFECYCLE                          │
│                                                              │
│  ┌─────────┐   ┌───────────┐   ┌────────────┐              │
│  │ Phase 1 │──▶│  Phase 2  │──▶│  Phase 3   │              │
│  │Planning │   │ Discovery │   │ Assessment │              │
│  └─────────┘   └───────────┘   └─────┬──────┘              │
│                                       │                      │
│  ┌─────────┐   ┌───────────┐   ┌─────▼──────┐              │
│  │ Phase 6 │◀──│  Phase 5  │◀──│  Phase 4   │              │
│  │Reporting│   │Post-Exploit│   │Exploitation│              │
│  └─────────┘   └───────────┘   └────────────┘              │
│                                                              │
│  Evidence Collection ──────────────────────── (continuous)   │
└──────────────────────────────────────────────────────────────┘
```

Each phase builds on the previous one. Evidence collection runs
continuously throughout all phases.

---

## Phase 1 — Planning & Reconnaissance

### Objective

Define scope, gather authorization, and collect passive intelligence
about the target before sending any traffic.

### Activities

| Activity | Description | SecureLab Support |
|----------|-------------|-------------------|
| **Scope definition** | Identify in-scope systems, IP ranges, domains, and test types | Target config files in `config/target_configs/` |
| **Authorization** | Obtain and document written permission | See [Security Policy](security-policy.md) authorization template |
| **Rules of engagement** | Define what is permitted and what is off-limits | Configure via `options` dict and `SecurityConfig` |
| **Passive recon** | DNS records, WHOIS, certificate transparency, public archives | External tools (not SecureLab's scope) |
| **Technology fingerprinting** | Identify web servers, frameworks, WAFs | Informs `waf_type` and `protection_level` in target configs |
| **Test plan** | Document test objectives, schedule, and deliverables | — |

### SecureLab Configuration

At the end of Phase 1, prepare your target configuration:

```python
target_config = {
    "target_url": "https://target.example.com",
    "target_type": "web",          # web, network, system, database, api
    "timeout": 30
}

options = {
    "max_attempts": 50,
    "delay_time": 1.0,             # Rate limiting (seconds)
    "verbose": True,
    "verify_ssl": False,           # True for production targets
    "allow_private_targets": False  # True only for local lab environments
}
```

And your JSON target config (optional, for advanced use):

```json
{
    "target_type": "web",
    "waf_type": "cloudflare",
    "protection_level": "high",
    "base_url": "https://target.example.com",
    "bypass_techniques": ["case_variation", "encoding"]
}
```

### Deliverables

- [ ] Signed authorization document
- [ ] Scope definition document
- [ ] Target configuration files
- [ ] Test plan with schedule

---

## Phase 2 — Discovery & Enumeration

### Objective

Actively identify the target's attack surface: open ports, running
services, application endpoints, and input vectors.

### Activities

| Activity | Description | SecureLab Module |
|----------|-------------|------------------|
| **Port scanning** | Identify open TCP ports | `PortScanner` |
| **Service enumeration** | Version detection, banner grabbing, SSL analysis | `ServiceEnumerator` |
| **Web crawling** | Discover pages, forms, parameters, APIs | External tools + manual review |
| **Input vector mapping** | Identify all user-controllable inputs | Manual + `InputValidator` for classification |
| **Technology stack identification** | Server, language, framework, database | `ServiceEnumerator` response headers |

### Using SecureLab for Discovery

```python
from exploits.network.port_scanning import PortScanner
from exploits.network.service_enumeration import ServiceEnumerator

target = {"target_url": "http://target.example.com", "target_type": "network"}

# Step 1: Port scan
scanner = PortScanner(target, {"max_attempts": 1000, "allow_private_targets": True})
scan_results = scanner.run()

# Step 2: Enumerate discovered services
enumerator = ServiceEnumerator(target)
enum_results = enumerator.run()
```

### Input Vector Categories

Document all input vectors found during discovery:

| Vector Type | Examples | Relevant Exploit Modules |
|-------------|----------|--------------------------|
| URL parameters | `?id=1&search=test` | SQLi, XSS, LFI |
| Form fields | Login forms, search boxes, comments | XSS, SQLi, CSRF |
| HTTP headers | User-Agent, Referer, Cookie | XSS, injection |
| File uploads | Profile images, document uploads | ArbitraryUpload, ExtensionBypass |
| API endpoints | REST/GraphQL parameters | SQLi, XSS, SSTI |
| WebSocket messages | Real-time data channels | Custom testing |

### Deliverables

- [ ] Port scan results
- [ ] Service enumeration report
- [ ] Input vector inventory (spreadsheet or document)
- [ ] Preliminary attack surface map

---

## Phase 3 — Vulnerability Assessment

### Objective

Systematically test each input vector and service for known vulnerability
classes. Focus on detection, not exploitation.

### Testing Order

Test from least to most intrusive:

1. **Information disclosure** — Error messages, version strings, debug output
2. **Configuration issues** — Default credentials, unnecessary services
3. **Injection flaws** — SQLi, XSS, command injection, SSTI, XXE
4. **Authentication weaknesses** — Brute force, session management, CSRF
5. **Authorization flaws** — IDOR, privilege escalation, path traversal
6. **Business logic** — Rate limiting, workflow bypasses

### Web Application Testing Matrix

| OWASP Category | Test | SecureLab Module | Payload Types |
|----------------|------|------------------|---------------|
| A01 — Broken Access Control | Path traversal | — (manual + payloads) | `LFI`, `RFI` |
| A01 — Broken Access Control | CSRF | `CSRFBypass` | `CSRF` |
| A02 — Cryptographic Failures | SSL/TLS analysis | `ServiceEnumerator` | — |
| A03 — Injection | SQL Injection | `UnionBasedSQLi`, `BlindSQLi`, `TimeBasedSQLi` | `SQLI_UNION`, `SQLI_BOOLEAN`, `SQLI_TIME`, `SQLI_ERROR`, `SQLI_STACKED` |
| A03 — Injection | XSS | `ReflectedXSS`, `StoredXSS`, `DomXSS` | `XSS_BASIC`, `XSS_DOM`, `XSS_STORED`, `XSS_REFLECTED` |
| A03 — Injection | Command Injection | — (payloads only) | `CMD_INJECTION` |
| A03 — Injection | SSTI | — (payloads only) | `SSTI` |
| A03 — Injection | XXE | — (payloads only) | `XXE` |
| A05 — Security Misconfiguration | Server configuration | `ServiceEnumerator` | — |
| A06 — Vulnerable Components | Version detection | `ServiceEnumerator` | — |
| A08 — Software Integrity | File upload bypass | `ArbitraryUpload`, `ExtensionBypass` | — |

### Running a Structured Assessment

```python
from exploits.web.xss.reflected_xss import ReflectedXSS
from exploits.web.sqli.union_based_sqli import UnionBasedSQLInjection
from exploits.web.sqli.blind_sqli import BlindSQLInjection
from exploits.web.sqli.time_based_sqli import TimeBasedSQLInjection
from exploits.web.csrf.csrf_bypass import CSRFBypass

target = {
    "target_url": "http://target.example.com/search",
    "target_type": "web",
    "timeout": 30
}

opts = {"max_attempts": 30, "delay_time": 0.5, "verbose": True, "allow_private_targets": True}

# Run each test category systematically
assessment_results = {}

tests = {
    "Reflected XSS":     ReflectedXSS(target, opts),
    "Union-Based SQLi":  UnionBasedSQLInjection(target, opts),
    "Blind SQLi":        BlindSQLInjection(target, opts),
    "Time-Based SQLi":   TimeBasedSQLInjection(target, opts),
    "CSRF Bypass":       CSRFBypass(target, opts),
}

for test_name, exploit in tests.items():
    print(f"\n{'='*60}")
    print(f"Running: {test_name}")
    print(f"{'='*60}")
    result = exploit.run()
    assessment_results[test_name] = result

    found = result["results"]["vulnerability_found"]
    risk = result["results"]["risk_level"]
    print(f"  Result: {'VULNERABLE' if found else 'Not vulnerable'} ({risk})")
```

### Payload Strategy

For each input vector, test with increasing sophistication:

1. **Simple payloads** — Basic detection probes
2. **Intermediate payloads** — Filter bypass attempts
3. **Advanced payloads** — WAF evasion, encoding chains

```python
from exploits.common import PayloadGenerator, PayloadConfig, PayloadType

gen = PayloadGenerator()

# Test a parameter through multiple complexity levels
for complexity in ["simple", "intermediate", "advanced"]:
    payloads = gen.library.get_payloads(PayloadType.SQLI_UNION, complexity)
    print(f"\n{complexity.upper()}: {len(payloads)} payloads")
    for p in payloads[:3]:
        print(f"  {p[:80]}")
```

### Deliverables

- [ ] Vulnerability assessment findings (per input vector)
- [ ] False positive analysis
- [ ] Preliminary risk ratings

---

## Phase 4 — Exploitation & Validation

### Objective

Confirm detected vulnerabilities through controlled exploitation.
Demonstrate real-world impact without causing damage.

### Principles

1. **Prove, don't destroy** — Demonstrate the vulnerability exists without
   causing lasting damage.
2. **Minimal footprint** — Use the simplest exploit that confirms the finding.
3. **Document everything** — Record every payload, request, and response.
4. **One vulnerability at a time** — Don't chain exploits unless specifically
   authorized to test attack chains.

### Exploitation Workflow

```
For each vulnerability detected in Phase 3:
  1. Select the appropriate exploit module
  2. Configure with target-specific parameters
  3. Run with rate limiting enabled
  4. Capture evidence (request, response, analysis)
  5. Verify the finding is not a false positive
  6. Document proof of concept
  7. Assess business impact
```

### Using BaseExploit's Evidence Collection

Every exploit module automatically collects evidence through the
`BaseExploit` infrastructure:

```python
# Inside a custom exploit's execute() method:
def execute(self):
    # Test the target
    response = self.send_request(method="GET", params={"id": payload})

    # Analyze the response
    analysis = self.analyze_response(
        response,
        success_indicators=["syntax error", "mysql_fetch"],
        error_indicators=["blocked", "forbidden"]
    )

    # If vulnerable, record evidence
    if analysis["vulnerability_indicators"]:
        self.mark_vulnerability_found(
            vuln_type="SQL Injection",
            severity="CRITICAL",
            description="Union-based SQLi in 'id' parameter"
        )

        self.add_evidence(
            evidence_type="request",
            data={"url": response.url, "payload": payload},
            description="Malicious SQL payload reflected in error message"
        )

        self.add_evidence(
            evidence_type="response",
            data={"status": response.status_code, "body_excerpt": response.text[:500]},
            description="Database error message disclosed in response"
        )

        self.add_recommendation(
            "Use parameterized queries / prepared statements",
            priority="HIGH"
        )

    return {
        "success": True,
        "vulnerability_found": self.vulnerability_found,
        "risk_level": self._assess_risk_level(),
        "details": analysis
    }
```

### Validation Techniques

| Vulnerability | Validation Method |
|---------------|-------------------|
| **SQL Injection** | Demonstrate data extraction (non-sensitive), cause detectable error |
| **XSS** | Show payload renders in response, demonstrate DOM modification |
| **CSRF** | Demonstrate state-changing action without user interaction |
| **File Upload** | Upload a benign file with a restricted extension |
| **Command Injection** | Execute a harmless command (`id`, `whoami`, `hostname`) |
| **SSTI** | Show template expression evaluation (`{{7*7}}` → `49`) |
| **LFI** | Read a non-sensitive file (`/etc/hostname`) |
| **Privilege Escalation** | Identify the misconfiguration; do not actually escalate |

### Deliverables

- [ ] Confirmed vulnerability list with proof of concept
- [ ] Evidence artifacts for each finding
- [ ] False positive removals (with justification)
- [ ] Impact assessment per vulnerability

---

## Phase 5 — Post-Exploitation Analysis

### Objective

Assess the potential impact of confirmed vulnerabilities if they were
exploited by an attacker. This phase is about understanding risk, not
causing damage.

### Activities

| Activity | Description | SecureLab Module |
|----------|-------------|------------------|
| **Impact assessment** | What data/systems could be compromised? | Manual analysis |
| **Lateral movement potential** | Could an attacker pivot to other systems? | `LateralMovement` |
| **Persistence opportunities** | Could an attacker maintain access? | `Persistence` |
| **Privilege escalation paths** | Could an attacker gain higher privileges? | `PrivilegeEscalation` |
| **Data exposure scope** | What sensitive data is reachable? | Manual analysis |
| **Attack chain analysis** | How could vulnerabilities be combined? | Manual analysis |

### System-Level Analysis

```python
from exploits.system.privilege_escalation import PrivilegeEscalation
from exploits.system.persistence import Persistence
from exploits.system.lateral_movement import LateralMovement

target = {"target_url": "http://target.example.com", "target_type": "system"}
opts = {"allow_private_targets": True}

# Analyze privilege escalation paths
privesc = PrivilegeEscalation(target, opts)
privesc_results = privesc.run()

# Analyze persistence mechanisms
persist = Persistence(target, opts)
persist_results = persist.run()

# Analyze lateral movement opportunities
lateral = LateralMovement(target, opts)
lateral_results = lateral.run()
```

### Impact Classification

| Impact Level | Description | Examples |
|--------------|-------------|----------|
| **Critical** | Full system compromise, mass data breach | RCE, admin takeover, database dump |
| **High** | Significant data exposure or service disruption | PII access, session hijacking, account takeover |
| **Medium** | Limited data exposure or functionality bypass | Stored XSS, CSRF on sensitive actions |
| **Low** | Information disclosure, minor functionality issues | Reflected XSS (self only), verbose errors |
| **Informational** | Best practice violations, no direct exploit | Missing headers, outdated (but unaffected) versions |

### Deliverables

- [ ] Impact assessment for each vulnerability
- [ ] Attack chain analysis (if applicable)
- [ ] Business risk summary

---

## Phase 6 — Reporting & Remediation

### Objective

Produce a clear, actionable report that enables the system owner to
understand and fix the vulnerabilities found.

### Report Structure

A good security test report includes:

#### 1. Executive Summary
- High-level findings (non-technical)
- Overall risk posture
- Key statistics (tests run, vulnerabilities found, severity breakdown)
- Top 3 recommendations

#### 2. Scope & Methodology
- Systems tested
- Testing period
- Methodology followed (reference this document)
- Tools used
- Limitations and caveats

#### 3. Findings (per vulnerability)

For each finding:

| Section | Content |
|---------|---------|
| **Title** | Clear, descriptive name |
| **Severity** | CRITICAL / HIGH / MEDIUM / LOW |
| **OWASP Reference** | e.g., A03:2021 — Injection |
| **CWE Reference** | e.g., CWE-89 (SQL Injection) |
| **Location** | URL, parameter, endpoint |
| **Description** | What the vulnerability is and why it matters |
| **Evidence** | Request/response pairs, screenshots, logs |
| **Impact** | What an attacker could do |
| **Reproduction Steps** | Exact steps to reproduce |
| **Remediation** | Specific fix guidance |
| **Priority** | Fix timeline recommendation |

#### 4. Remediation Summary
- Prioritized list of all remediations
- Quick wins vs. long-term improvements
- Architecture recommendations

#### 5. Appendices
- Full technical details
- Raw evidence
- Tool output
- Methodology details

### Generating Reports from SecureLab Results

```python
import json
from datetime import datetime

def generate_report(results_list, output_path="report.json"):
    """Generate a structured report from multiple exploit results."""

    findings = []
    for result in results_list:
        if result["results"]["vulnerability_found"]:
            findings.append({
                "title": result["exploit_info"]["name"],
                "severity": result["exploit_info"]["severity"],
                "description": result["exploit_info"]["description"],
                "references": result["exploit_info"]["references"],
                "risk_level": result["results"]["risk_level"],
                "evidence": result["results"]["evidence"],
                "recommendations": result["results"]["recommendations"],
                "execution_time": result["execution_info"]["duration"],
            })

    report = {
        "report_metadata": {
            "generated": datetime.now().isoformat(),
            "framework": "SecureLab M3 v2.0.0",
            "methodology": "OWASP Testing Guide v4.2 aligned",
        },
        "summary": {
            "total_tests": len(results_list),
            "vulnerabilities_found": len(findings),
            "critical": sum(1 for f in findings if f["severity"] == "CRITICAL"),
            "high": sum(1 for f in findings if f["severity"] == "HIGH"),
            "medium": sum(1 for f in findings if f["severity"] == "MEDIUM"),
            "low": sum(1 for f in findings if f["severity"] == "LOW"),
        },
        "findings": sorted(findings, key=lambda f:
            {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}.get(f["severity"], 4)
        ),
    }

    with open(output_path, "w") as f:
        json.dump(report, f, indent=2, default=str)

    return report
```

### Deliverables

- [ ] Complete security test report
- [ ] Executive summary for management
- [ ] Remediation plan with priorities and timelines
- [ ] Evidence archive (encrypted)

---

## Evidence Collection

Evidence collection is a continuous process that runs through all phases.
SecureLab M3 automates much of this through `BaseExploit`.

### Evidence Types

| Type | Content | When Collected |
|------|---------|----------------|
| **Request** | HTTP method, URL, headers, body, payload used | Every test request |
| **Response** | Status code, headers, body excerpt, timing | Every test response |
| **Vulnerability** | Vulnerability type, severity, description | When a vulnerability is confirmed |
| **Error** | Error messages, stack traces, debug output | When the target leaks information |
| **Configuration** | Target settings, test options, environment | Start of each test |
| **Analysis** | Response analysis results, pattern matches | After response analysis |

### Automatic Evidence in BaseExploit

Every exploit module automatically records:

- **Execution log** — Timestamped audit trail of every step
- **Evidence list** — Findings added via `add_evidence()`
- **Recommendations** — Remediation guidance via `add_recommendation()`
- **Execution metadata** — Start time, end time, duration, config

### Evidence Best Practices

1. **Timestamp everything** — All evidence is automatically timestamped by BaseExploit
2. **Include full context** — Request AND response, not just one side
3. **Redact sensitive data** — Credentials and PII are auto-redacted in logs
4. **Preserve original** — Store the raw data alongside any sanitized version
5. **Chain of custody** — Document who ran the test, when, and with what tools
6. **Reproducibility** — Include enough detail for anyone to reproduce the finding

### Saving Evidence

```python
import json

results = exploit.run()

# Save full results (includes all evidence and execution log)
with open("evidence/test_results.json", "w") as f:
    json.dump(results, f, indent=2, default=str)

# Extract just the evidence
evidence = results["results"]["evidence"]
with open("evidence/findings.json", "w") as f:
    json.dump(evidence, f, indent=2, default=str)
```

---

## Risk Scoring

SecureLab M3 uses a severity-based risk model aligned with CVSS v3.1
base score ranges.

### Severity Levels

| Level | CVSS Range | Description | Typical Findings |
|-------|------------|-------------|------------------|
| **CRITICAL** | 9.0–10.0 | Immediate, trivially exploitable, full compromise | RCE, unauthenticated admin access, mass data extraction |
| **HIGH** | 7.0–8.9 | Significant impact, moderate exploitation difficulty | SQLi with data extraction, stored XSS, arbitrary file upload |
| **MEDIUM** | 4.0–6.9 | Limited impact or requires specific conditions | CSRF, reflected XSS, information disclosure |
| **LOW** | 0.1–3.9 | Minor impact, difficult to exploit | Verbose errors, missing headers, outdated components |
| **NONE** | 0.0 | No vulnerability detected | — |

### Risk Calculation

SecureLab maps exploit severity directly to risk level when a vulnerability
is confirmed:

```python
# From BaseExploit._assess_risk_level()
severity_to_risk = {
    'CRITICAL': 'CRITICAL',
    'HIGH': 'HIGH',
    'MEDIUM': 'MEDIUM',
    'LOW': 'LOW'
}
```

For more nuanced risk assessment, consider these additional factors:

| Factor | Impact on Risk |
|--------|----------------|
| **Exposure** | Internet-facing → higher; internal only → lower |
| **Authentication required** | None → higher; admin-only → lower |
| **User interaction** | None → higher; requires click → lower |
| **Data sensitivity** | PII/financial → higher; public data → lower |
| **Compensating controls** | WAF/IDS present → slightly lower |

---

## OWASP Top 10 Mapping

How SecureLab M3 modules map to the [OWASP Top 10 (2021)](https://owasp.org/Top10/):

| # | OWASP Category | SecureLab Modules | Payload Types |
|---|----------------|-------------------|---------------|
| A01 | Broken Access Control | `CSRFBypass`, `PrivilegeEscalation` | `CSRF`, `LFI`, `RFI` |
| A02 | Cryptographic Failures | `ServiceEnumerator` (SSL analysis) | — |
| A03 | Injection | `UnionBasedSQLi`, `BlindSQLi`, `TimeBasedSQLi`, `ReflectedXSS`, `StoredXSS`, `DomXSS` | `SQLI_*`, `XSS_*`, `CMD_INJECTION`, `SSTI`, `XXE`, `LDAP`, `XPATH` |
| A04 | Insecure Design | Manual testing | — |
| A05 | Security Misconfiguration | `ServiceEnumerator`, `Persistence` | — |
| A06 | Vulnerable & Outdated Components | `ServiceEnumerator` (version detection) | — |
| A07 | Identification & Authentication Failures | `CSRFBypass` (session management) | `CSRF` |
| A08 | Software & Data Integrity Failures | `ArbitraryUpload`, `ExtensionBypass` | — |
| A09 | Security Logging & Monitoring Failures | `Persistence` (log analysis) | — |
| A10 | Server-Side Request Forgery | — (payloads via `PayloadGenerator`) | Custom |

---

## MITRE ATT&CK Mapping

How SecureLab M3 modules map to [MITRE ATT&CK](https://attack.mitre.org/) tactics:

| ATT&CK Tactic | Technique IDs | SecureLab Modules |
|----------------|---------------|-------------------|
| **Reconnaissance** | T1595 (Active Scanning) | `PortScanner`, `ServiceEnumerator` |
| **Initial Access** | T1190 (Exploit Public-Facing App) | All web exploit modules |
| **Execution** | T1059 (Command & Scripting Interpreter) | `CMD_INJECTION` payloads |
| **Persistence** | T1053 (Scheduled Task/Job), T1543 (Create/Modify System Process) | `Persistence` |
| **Privilege Escalation** | T1548 (Abuse Elevation Control), T1068 (Exploitation for Priv Esc) | `PrivilegeEscalation` |
| **Discovery** | T1046 (Network Service Discovery) | `PortScanner`, `ServiceEnumerator` |
| **Lateral Movement** | T1021 (Remote Services), T1210 (Exploitation of Remote Services) | `LateralMovement` |
| **Collection** | T1005 (Data from Local System) | `LFI` payloads |
| **Impact** | T1565 (Data Manipulation) | `SQLI_STACKED` payloads (detection only) |

---

## Testing Checklists

### Pre-Engagement Checklist

- [ ] Written authorization obtained and signed
- [ ] Scope clearly defined (systems, IPs, domains, test types)
- [ ] Rules of engagement documented
- [ ] Emergency contacts exchanged
- [ ] Testing window agreed
- [ ] Communication plan in place
- [ ] Test environment validated
- [ ] SecureLab M3 installed and configured
- [ ] Target configurations prepared

### Web Application Testing Checklist

- [ ] **Information Gathering**
  - [ ] Application mapping (pages, endpoints, parameters)
  - [ ] Technology fingerprinting (server, framework, WAF)
  - [ ] Authentication mechanism identification
- [ ] **Injection Testing**
  - [ ] SQL Injection (Union, Boolean, Time-based, Error-based)
  - [ ] Cross-Site Scripting (Reflected, Stored, DOM-based)
  - [ ] Command Injection
  - [ ] Server-Side Template Injection
  - [ ] XML External Entity (XXE)
  - [ ] LDAP Injection
  - [ ] XPath Injection
- [ ] **Authentication & Session**
  - [ ] CSRF protection testing
  - [ ] Session management analysis
  - [ ] Cookie security attributes
- [ ] **Access Control**
  - [ ] Path traversal / Local File Inclusion
  - [ ] Remote File Inclusion
  - [ ] Privilege escalation
  - [ ] IDOR testing
- [ ] **File Upload**
  - [ ] Extension bypass testing
  - [ ] Content-type validation
  - [ ] File content analysis
  - [ ] Path traversal via filename
- [ ] **Configuration**
  - [ ] SSL/TLS configuration
  - [ ] Security headers
  - [ ] Error handling
  - [ ] Default credentials

### Network Testing Checklist

- [ ] Port scanning (TCP)
- [ ] Service enumeration and version detection
- [ ] Banner grabbing
- [ ] SSL/TLS analysis
- [ ] Protocol fuzzing
- [ ] Default credential testing

### System Testing Checklist

- [ ] SUID/SGID binary analysis
- [ ] Sudo misconfiguration check
- [ ] Writable path analysis
- [ ] Kernel version assessment
- [ ] Cron job review
- [ ] Service configuration audit
- [ ] SSH key and authorized_keys review
- [ ] Shell profile inspection
- [ ] Network share discovery
- [ ] Trust relationship mapping

### Post-Engagement Checklist

- [ ] All findings documented with evidence
- [ ] Risk ratings assigned to all findings
- [ ] Recommendations provided for each finding
- [ ] Report drafted and reviewed
- [ ] Report delivered to stakeholder
- [ ] Remediation plan discussed
- [ ] Evidence archived securely
- [ ] Test artifacts cleaned up
- [ ] Debrief meeting scheduled

---

## Appendix: SecureLab Module Reference by Phase

| Phase | Module | Purpose |
|-------|--------|---------|
| **Planning** | `config/settings.py` | Framework configuration |
| **Planning** | `config/target_configs/` | Target-specific settings |
| **Discovery** | `PortScanner` | TCP port scanning |
| **Discovery** | `ServiceEnumerator` | Service fingerprinting |
| **Assessment** | `ReflectedXSS` | Reflected XSS detection |
| **Assessment** | `StoredXSS` | Stored XSS detection |
| **Assessment** | `DomXSS` | DOM-based XSS detection |
| **Assessment** | `UnionBasedSQLInjection` | Union-based SQLi |
| **Assessment** | `BlindSQLInjection` | Boolean blind SQLi |
| **Assessment** | `TimeBasedSQLInjection` | Time-based blind SQLi |
| **Assessment** | `CSRFBypass` | CSRF vulnerability detection |
| **Assessment** | `ArbitraryUpload` | File upload vulnerabilities |
| **Assessment** | `ExtensionBypass` | Extension filter bypass |
| **Assessment** | `ProtocolFuzzer` | Protocol-level fuzzing |
| **Exploitation** | `PayloadGenerator` | Payload generation (19 types) |
| **Exploitation** | `PayloadEncoder` | Payload encoding (29 types) |
| **Exploitation** | `EncoderChain` | Multi-layer encoding |
| **Post-Exploit** | `PrivilegeEscalation` | Privilege escalation analysis |
| **Post-Exploit** | `Persistence` | Persistence mechanism analysis |
| **Post-Exploit** | `LateralMovement` | Lateral movement analysis |
| **All Phases** | `InputValidator` | Input validation and threat detection |
| **All Phases** | `BaseExploit` | Evidence collection, logging, execution |

---

*SecureLab M3 v2.0.0 · For educational and authorized security research only.*
