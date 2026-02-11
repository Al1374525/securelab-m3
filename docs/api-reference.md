# SecureLab M3 — API Reference

> **Version 2.0.0** · Security Research & Educational Framework
>
> ⚠️ **For authorized security testing and education only.**

---

## Table of Contents

- [Architecture Overview](#architecture-overview)
- [Core Framework](#core-framework)
  - [BaseExploit](#baseexploit)
- [Payload System](#payload-system)
  - [PayloadGenerator](#payloadgenerator)
  - [PayloadLibrary](#payloadlibrary)
  - [PayloadCustomizer](#payloadcustomizer)
  - [PayloadConfig](#payloadconfig)
  - [PayloadType](#payloadtype)
  - [PayloadEncoding](#payloadencoding)
- [Encoding System](#encoding-system)
  - [PayloadEncoder (Advanced)](#payloadencoder-advanced)
  - [EncoderChain](#encoderchain)
  - [EncodingConfig](#encodingconfig)
  - [EncodingType](#encodingtype)
- [Validation System](#validation-system)
  - [InputValidator (Advanced)](#inputvalidator-advanced)
  - [ThreatPatterns](#threatpatterns)
  - [ValidationRule](#validationrule)
  - [ValidationResult](#validationresult)
- [Utility Modules](#utility-modules)
  - [InputValidator (Basic)](#inputvalidator-basic)
  - [HttpHelper](#httphelper)
  - [SecurityUtils](#securityutils)
  - [TimeUtils](#timeutils)
- [Configuration System](#configuration-system)
  - [SecureLabConfig](#securelabconfig)
  - [SecurityConfig](#securityconfig)
  - [LoggingConfig](#loggingconfig)
  - [ExploitConfig](#exploitconfig)
  - [DatabaseConfig](#databaseconfig)
- [Exploit Modules](#exploit-modules)
  - [Web — XSS](#web--xss)
  - [Web — SQL Injection](#web--sql-injection)
  - [Web — CSRF](#web--csrf)
  - [Web — File Upload](#web--file-upload)
  - [Network](#network-exploits)
  - [System](#system-exploits)
- [Convenience Functions](#convenience-functions)
- [Enumerations Quick-Reference](#enumerations-quick-reference)

---

## Architecture Overview

```
securelab-m3/
├── config/
│   └── settings.py          # SecureLabConfig, dataclass configs
├── exploits/
│   ├── common/              # Shared framework code
│   │   ├── base_exploit.py  # BaseExploit ABC
│   │   ├── payload_generator.py
│   │   ├── encoder.py
│   │   ├── validation.py
│   │   ├── utils.py
│   │   ├── target_manager.py
│   │   └── framework_integration.py
│   ├── web/                 # Web exploit modules
│   │   ├── xss/             # ReflectedXSS, StoredXSS, DomXSS
│   │   ├── sqli/            # UnionBasedSQLi, BlindSQLi, TimeBasedSQLi
│   │   ├── csrf/            # CSRFBypass
│   │   └── file_upload/     # ArbitraryUpload, ExtensionBypass
│   ├── network/             # PortScanner, ServiceEnumerator, ProtocolFuzzer
│   └── system/              # PrivilegeEscalation, Persistence, LateralMovement
└── docs/
```

All exploit modules inherit from `BaseExploit` and share the integrated
payload generator, encoder, and validation toolchain.

---

## Core Framework

### BaseExploit

```python
from exploits.common import BaseExploit
```

**Module:** `exploits.common.base_exploit`

Abstract base class for every exploit module. Provides HTTP session management,
payload generation/encoding integration, evidence collection, execution
orchestration, and a complete audit trail.

#### Class Attributes (must be set by subclasses)

| Attribute     | Type        | Description                                |
|---------------|-------------|--------------------------------------------|
| `name`        | `str`       | Human-readable exploit name                |
| `description` | `str`       | Brief description of the exploit           |
| `severity`    | `str`       | One of `CRITICAL`, `HIGH`, `MEDIUM`, `LOW` |
| `references`  | `List[str]` | CVE IDs, OWASP links, CWE references      |

#### Constructor

```python
BaseExploit(target_config: dict, options: dict = None)
```

**Parameters:**

| Name            | Type   | Required | Description |
|-----------------|--------|----------|-------------|
| `target_config` | `dict` | Yes      | Must contain `target_url` (str) and `target_type` (str: `web`/`network`/`system`/`database`/`api`). Optional keys: `timeout` (1–300), `description`. |
| `options`       | `dict` | No       | Optional overrides: `max_attempts` (1–1000), `delay_time` (0–60s), `verbose` (bool), `verify_ssl` (bool), `allow_private_targets` (bool), `max_payload_length` (int). |

**Raises:** `ValueError` for invalid config, `TypeError` for wrong types.

#### Instance Attributes (set after `__init__`)

| Attribute            | Type                | Description |
|----------------------|---------------------|-------------|
| `target_config`      | `dict`              | Validated/sanitized target configuration |
| `options`            | `dict`              | Validated/sanitized options |
| `results`            | `list`              | Collected results |
| `execution_log`      | `list`              | Timestamped audit trail |
| `vulnerability_found`| `bool`              | Flag set by `mark_vulnerability_found()` |
| `evidence`           | `list`              | Evidence items |
| `recommendations`    | `list`              | Security recommendations |
| `payload_generator`  | `PayloadGenerator`  | Integrated payload generator |
| `encoder`            | `PayloadEncoder`    | Integrated encoder |
| `session`            | `requests.Session`  | Pre-configured HTTP session |
| `logger`             | `logging.Logger`    | Per-instance logger |

#### Abstract Methods (must override)

##### `validate_target() → bool`

Check that the target is reachable and appropriate for this exploit. Return
`True` if the target passes all prerequisites.

##### `execute() → dict`

Perform the exploit logic. Must return a dict containing at minimum:

```python
{
    "success": bool,
    "vulnerability_found": bool,
    "risk_level": str,          # CRITICAL/HIGH/MEDIUM/LOW/NONE
    "evidence": list,
    "recommendations": list
}
```

#### Key Public Methods

##### `run() → dict`

Top-level entry point. Calls `validate_target()` → `execute()` → `cleanup()`
with full error handling. Returns finalized results including exploit metadata,
execution timing, and the full audit log.

```python
exploit = MyExploit(target_config)
results = exploit.run()
print(results['results']['vulnerability_found'])
```

##### `generate_payload(payload_type, encoding=NONE, custom_payload=None, **kwargs) → str`

Generate a payload through the integrated `PayloadGenerator`.

```python
payload = self.generate_payload(
    PayloadType.XSS_BASIC,
    encoding=PayloadEncoding.URL,
    target_parameter="search",
    randomize=True
)
```

##### `encode_payload(payload, encoding_type, **kwargs) → str`

Encode a payload through the integrated `PayloadEncoder`.

```python
encoded = self.encode_payload(
    payload,
    EncodingType.BASE64,
    preserve_structure=True
)
```

##### `send_request(method="GET", url=None, data=None, headers=None, params=None, **kwargs) → requests.Response`

Send an HTTP request with automatic rate-limiting, logging, URL safety
validation, and configurable timeouts. Uses `target_config['target_url']`
when `url` is `None`.

##### `analyze_response(response, success_indicators=None, error_indicators=None) → dict`

Analyze an HTTP response for vulnerability indicators (SQL errors, stack
traces, debug output, etc.). Returns detailed analysis including
`vulnerability_indicators`, `response_time`, and matched patterns.

##### `add_evidence(evidence_type, data, description=None)`

Record evidence of a finding. Evidence is timestamped and included in the
final results.

##### `mark_vulnerability_found(vuln_type, severity=None, description=None)`

Flag that a vulnerability was confirmed. Automatically adds evidence and
updates `self.vulnerability_found`.

##### `add_recommendation(recommendation, priority="MEDIUM")`

Attach a remediation recommendation to the results.

##### `validate_payload(payload) → bool`

Safety check — rejects payloads containing destructive patterns (fork bombs,
`rm -rf /`, filesystem wipes, etc.).

##### `create_test_request(payload, parameter=None, method="GET") → dict`

Build a request config dict with the payload injected into the specified
parameter. Validates the payload first.

##### `batch_test_payloads(payloads, parameter=None) → List[dict]`

Test a list of payloads sequentially with rate-limiting. Returns per-payload
results with response analysis.

##### `cleanup()`

Resource cleanup (HTTP session, temp files, connections). Override
`_custom_cleanup()` in subclasses for additional logic.

##### `get_execution_summary() → dict`

Lightweight summary: exploit name, executed flag, duration, target info.

---

## Payload System

### PayloadGenerator

```python
from exploits.common import PayloadGenerator
```

**Module:** `exploits.common.payload_generator`

Main class for generating security testing payloads with built-in library,
customization, encoding, WAF adaptation, and target-specific tuning.

#### Constructor

```python
PayloadGenerator()
```

No arguments. Automatically initializes `PayloadLibrary` and
`PayloadCustomizer`.

#### Methods

##### `generate_payload(config: PayloadConfig) → str`

Generate a single payload based on the provided configuration. Applies
randomization, bypass techniques, encoding, parameter injection, and
length restrictions in sequence.

```python
from exploits.common import PayloadGenerator, PayloadConfig, PayloadType, PayloadEncoding

gen = PayloadGenerator()
config = PayloadConfig(
    payload_type=PayloadType.SQLI_UNION,
    encoding=PayloadEncoding.URL,
    target_parameter="id",
    bypass_filters=True,
    randomize=True
)
payload = gen.generate_payload(config)
```

##### `generate_multiple_payloads(config: PayloadConfig, count: int = 10) → List[str]`

Generate `count` payload variants for the configured type, drawing from all
complexity levels in the library.

##### `generate_target_specific_payload(config, target_config) → str`

Adapt a payload to a specific target's WAF type, base URL, bypass techniques,
and protection level.

##### `generate_payload_suite(target_config, payload_types=None) → Dict[str, List[str]]`

Generate a comprehensive suite of payloads organized by type, automatically
selecting relevant types based on the target's characteristics.

##### `get_payload_info(payload_type) → dict`

Return metadata: total count, complexity levels, and example payloads.

##### `list_available_types() → List[PayloadType]`

List all payload types that have entries in the library.

---

### PayloadLibrary

```python
from exploits.common import PayloadLibrary
```

Pre-built payload collection organized by `PayloadType` and complexity level
(`simple`, `intermediate`, `advanced`).

| Method | Returns | Description |
|--------|---------|-------------|
| `get_payloads(payload_type, complexity="simple")` | `List[str]` | Payloads at a specific complexity |
| `get_all_payloads(payload_type)` | `List[str]` | All payloads across complexities |
| `search_payloads(keyword, payload_type=None)` | `List[dict]` | Search by keyword |

---

### PayloadCustomizer

Static utility methods for adapting payloads:

| Method | Description |
|--------|-------------|
| `randomize_payload(payload)` | Random case variation on keywords |
| `add_bypass_techniques(payload, techniques)` | Apply `comments`, `case_variation`, `null_bytes`, `double_encoding` |
| `inject_parameter(payload, parameter, value=None)` | Wrap payload in parameter context |

---

### PayloadConfig

```python
@dataclass
class PayloadConfig:
    payload_type: PayloadType        # Required
    encoding: PayloadEncoding = NONE
    target_parameter: str = ""
    custom_payload: str = ""
    randomize: bool = False
    bypass_filters: bool = False
    max_length: int = 1000
    include_comments: bool = False
    case_variations: bool = False
    null_bytes: bool = False
```

---

### PayloadType

Enum of 19 supported payload categories:

| Value | Category |
|-------|----------|
| `XSS_BASIC`, `XSS_ADVANCED`, `XSS_DOM`, `XSS_STORED`, `XSS_REFLECTED` | Cross-Site Scripting |
| `SQLI_UNION`, `SQLI_BOOLEAN`, `SQLI_TIME`, `SQLI_ERROR`, `SQLI_STACKED` | SQL Injection |
| `CMD_INJECTION` | Command Injection |
| `LFI`, `RFI` | File Inclusion |
| `CSRF` | Cross-Site Request Forgery |
| `XXE` | XML External Entity |
| `SSTI` | Server-Side Template Injection |
| `LDAP` | LDAP Injection |
| `XPATH` | XPath Injection |
| `CUSTOM` | User-defined payload |

---

### PayloadEncoding

Enum for payload encoding applied during generation:

`NONE` · `URL` · `HTML` · `BASE64` · `HEX` · `UNICODE` · `DOUBLE_URL` · `MIXED`

---

## Encoding System

### PayloadEncoder (Advanced)

```python
from exploits.common import AdvancedEncoder
# or
from exploits.common.encoder import PayloadEncoder
```

**Module:** `exploits.common.encoder`

Advanced encoder with 29 encoding types, multi-layer encoding, WAF-specific
bypass generation, and encoding effectiveness analysis.

#### Constructor

```python
PayloadEncoder()
```

#### Methods

##### `encode(payload: str, config: EncodingConfig) → str`

Primary encoding method. Applies the specified encoding, optional
multi-encoding, and randomization.

```python
from exploits.common.encoder import PayloadEncoder, EncodingConfig, EncodingType

encoder = PayloadEncoder()
config = EncodingConfig(
    encoding_type=EncodingType.URL,
    randomize=True,
    bypass_level=2
)
result = encoder.encode("<script>alert(1)</script>", config)
```

##### `decode(encoded_payload: str, encoding_type: EncodingType) → str`

Reverse an encoding. Supported for: `URL`, `URL_DOUBLE`, `BASE64`, `HEX`,
`ROT13`, `REVERSE`, `UNICODE`.

##### `create_bypass_payload(payload, target_waf="generic") → str`

Apply WAF-specific bypass strategies. Supported WAFs:
`generic`, `modsecurity`, `cloudflare`, `aws_waf`, `akamai`, `imperva`.

```python
bypass = encoder.create_bypass_payload(
    "<script>alert(1)</script>",
    target_waf="cloudflare"
)
```

##### `create_adaptive_payload(payload, target_config) → str`

Automatically adapt encoding based on target configuration (WAF type,
protection level, character restrictions).

##### `generate_encoding_variants(payload, count=5) → List[dict]`

Generate multiple encoding variants with metadata (encoding type, length,
complexity, randomization flag).

##### `analyze_encoding_effectiveness(original, encoded, encoding_type) → dict`

Analyze size increase ratio, character diversity, suspicious pattern
detection, reversibility, and bypass potential rating.

##### `list_available_encodings() → List[EncodingType]`

Return all 29 supported encoding types.

##### `get_encoding_info(encoding_type) → dict`

Description, use cases, and bypass level for the given encoding.

---

### EncoderChain

Chain multiple encodings together for layered obfuscation.

```python
from exploits.common.encoder import EncoderChain, EncodingType

chain = EncoderChain()
chain.add_encoding(EncodingType.MIXED_CASE)
chain.add_encoding(EncodingType.URL)
chain.add_encoding(EncodingType.BASE64)

result = chain.encode_chain("<script>alert('XSS')</script>")
chain.clear_chain()
```

| Method | Description |
|--------|-------------|
| `add_encoding(encoding_type, config=None)` | Append encoding step |
| `encode_chain(payload) → str` | Apply all steps in order |
| `clear_chain()` | Reset chain |
| `get_chain_info() → List[dict]` | Inspect current chain |

---

### EncodingConfig

```python
@dataclass
class EncodingConfig:
    encoding_type: EncodingType       # Required
    preserve_structure: bool = True
    apply_multiple: bool = False      # Layer 2–3 random encodings
    randomize: bool = False           # Randomize across chunks
    bypass_level: int = 1             # 1=basic, 2=intermediate, 3=advanced
    custom_function: Callable = None  # For EncodingType.CUSTOM
    target_chars: List[str] = None    # Selective encoding
    replacement_chars: Dict = None
```

---

### EncodingType

29 encoding types organized into categories:

| Category | Types |
|----------|-------|
| **Basic** | `URL`, `URL_DOUBLE`, `URL_UNICODE`, `HTML_ENTITY`, `HTML_ENTITY_DECIMAL`, `HTML_ENTITY_HEX` |
| **Binary** | `BASE64`, `BASE32`, `HEX`, `BINARY`, `OCTAL` |
| **Unicode** | `UNICODE`, `UNICODE_DOUBLE`, `UTF7`, `UTF16`, `UTF32` |
| **Obfuscation** | `ROT13`, `REVERSE`, `CASE_SWAP`, `MIXED_CASE`, `CHAR_CODE`, `STRING_CONCAT`, `COMMENT_INJECTION`, `WHITESPACE_VARIATION` |
| **WAF Bypass** | `PARAMETER_POLLUTION`, `NEWLINE_BYPASS`, `TAB_BYPASS`, `NULL_BYTE` |
| **Custom** | `CUSTOM` |

---

## Validation System

### InputValidator (Advanced)

```python
from exploits.common import AdvancedValidator
# or
from exploits.common.validation import InputValidator
```

**Module:** `exploits.common.validation`

Multi-layer input validation with type-specific validators, compiled threat
pattern detection, risk scoring, and adaptive rule generation.

#### Constructor

```python
InputValidator(default_level: ValidationLevel = ValidationLevel.MODERATE)
```

#### Methods

##### `validate(input_data: str, rule: ValidationRule) → ValidationResult`

Core validation: length → characters → patterns → type-specific checks →
threat detection → sanitization → risk assessment.

```python
from exploits.common.validation import InputValidator, ValidationRule, InputType, ValidationLevel

validator = InputValidator()
rule = ValidationRule(
    input_type=InputType.URL,
    level=ValidationLevel.STRICT,
    max_length=2048
)
result = validator.validate("https://example.com/test?q=1", rule)
print(result.is_valid, result.risk_level, result.detected_threats)
```

##### `validate_multiple(inputs: dict, rules: dict) → Dict[str, ValidationResult]`

Validate a batch of named inputs against their corresponding rules.

##### `create_validation_summary(results) → dict`

Aggregate statistics: valid/invalid counts, risk levels, threat types,
all errors and warnings.

##### `validate_with_context(input_data, context) → ValidationResult`

Context-aware validation factoring in user role, trust level, session
validity, IP reputation, and violation history.

##### `batch_validate_with_ml_scoring(inputs) → dict`

Validate all inputs and compute per-input threat scores (0–100), an overall
score, risk category (`MINIMAL`/`LOW`/`MEDIUM`/`HIGH`/`CRITICAL`), and
security recommendations.

##### `create_adaptive_rule(target_config, input_type) → ValidationRule`

Auto-generate a validation rule tuned to a target's protection level and WAF.

---

### ThreatPatterns

Static collection of compiled regex patterns for seven attack categories:

| Attribute | Patterns |
|-----------|----------|
| `SQL_INJECTION` | UNION/SELECT, boolean logic, encoding tricks, timing functions |
| `XSS` | Script tags, event handlers, JS URIs, DOM access |
| `COMMAND_INJECTION` | Shell metacharacters, common binaries |
| `PATH_TRAVERSAL` | `../`, encoded variants, sensitive file paths |
| `LDAP_INJECTION` | LDAP filter metacharacters |
| `XXE` | DOCTYPE, ENTITY, SYSTEM/PUBLIC declarations |
| `SSTI` | Template delimiters (`{{}}`, `${}`, `{%%}`) |

**Class methods:**

- `get_patterns_for_type(threat_type: str) → List[str]`
- `get_all_patterns() → Dict[str, List[str]]`

---

### ValidationRule

```python
@dataclass
class ValidationRule:
    input_type: InputType                    # Required
    level: ValidationLevel = MODERATE
    max_length: int = 1000
    min_length: int = 0
    allowed_chars: str = None
    forbidden_chars: str = None
    allowed_patterns: List[str] = None
    forbidden_patterns: List[str] = None
    custom_validator: Callable = None
    sanitize: bool = True
    strip_whitespace: bool = True
    normalize_encoding: bool = True
```

---

### ValidationResult

```python
@dataclass
class ValidationResult:
    is_valid: bool
    original_input: str
    sanitized_input: str = None
    errors: List[str]             # Validation failures
    warnings: List[str]           # Non-blocking concerns
    risk_level: str = "LOW"       # NONE/LOW/MEDIUM/HIGH
    detected_threats: List[str]   # e.g. ["sql_injection", "xss"]
```

---

## Utility Modules

**Module:** `exploits.common.utils`

### InputValidator (Basic)

Lightweight validation utilities (no threat pattern compilation).

| Method | Signature | Description |
|--------|-----------|-------------|
| `is_valid_url` | `(url, allowed_schemes=None) → bool` | Safe URL check |
| `sanitize_string` | `(text, max_length=1000, allow_html=False) → str` | Strip control chars, scripts, event handlers |
| `is_valid_ip` | `(ip) → bool` | IPv4 validation |
| `is_valid_port` | `(port) → bool` | Port range 1–65535 |
| `validate_payload` | `(payload, max_length=10000) → bool` | Reject destructive patterns |

---

### HttpHelper

```python
from exploits.common import HttpHelper

http = HttpHelper(timeout=30, user_agent=None, verify_ssl=False)
result = http.make_request("https://example.com", method="GET")
```

**Constructor:** `HttpHelper(timeout=30, user_agent=None, verify_ssl=False)`

**`make_request(url, method, data, headers, follow_redirects) → dict`**

Returns:
```python
{
    "url": str,
    "method": str,
    "status_code": int,
    "headers": dict,
    "content": str,
    "content_length": int,
    "response_time": float,
    "error": str | None,
    "redirects": list
}
```

Handles cookies automatically across requests via `session_cookies`.

---

### SecurityUtils

| Method | Signature | Description |
|--------|-----------|-------------|
| `generate_secure_token` | `(length=32) → str` | Cryptographic hex token |
| `hash_string` | `(text, algorithm="sha256") → str` | MD5/SHA1/SHA256/SHA512 |
| `create_hmac` | `(message, key, algorithm="sha256") → str` | HMAC generation |
| `safe_file_write` | `(filepath, content, max_size=10MB) → bool` | Size-limited write with `0o600` permissions |

---

### TimeUtils

| Method | Signature | Description |
|--------|-----------|-------------|
| `sleep_with_jitter` | `(base_delay, jitter_percent=0.1)` | Randomized delay to evade detection |
| `measure_response_time` | `(func, *args, **kwargs) → (result, seconds)` | Function timing |
| `is_response_delayed` | `(response_time, baseline, threshold=2.0) → bool` | Detect time-based injection |

---

## Configuration System

**Module:** `config.settings`

### SecureLabConfig

Top-level configuration manager with environment variable support, JSON file
loading, validation, and directory bootstrapping.

```python
from config.settings import get_config, reload_config

config = get_config(environment="development")
config = get_config(config_file="/path/to/custom.json")
config = reload_config()  # Force re-initialization
```

**Constructor:** `SecureLabConfig(config_file=None, environment=None)`

Falls back to `SECURELAB_ENV` env var (default: `development`).

**Attributes:**

| Name       | Type             | Description |
|------------|------------------|-------------|
| `security` | `SecurityConfig` | Input limits, timeouts, protocol allow-lists |
| `logging`  | `LoggingConfig`  | Log levels, paths, redaction |
| `exploits` | `ExploitConfig`  | Payload dirs, evidence, SSL, reporting |
| `database` | `DatabaseConfig` | DB connection, pooling, backups |

**Methods:**

| Method | Returns | Description |
|--------|---------|-------------|
| `get_target_config_path(target_type)` | `Path` | Path to `config/target_configs/{type}_targets.json` |
| `get_log_file_path()` | `Path` | Today's log file path |
| `get_database_url()` | `str` | SQLAlchemy-style connection URL |
| `to_dict()` | `dict` | Full serialized configuration |
| `save_config(filepath=None)` | — | Persist config to JSON |

**Environment Variables:**

| Variable | Maps To |
|----------|---------|
| `SECURELAB_ENV` | `environment` |
| `SECURELAB_MAX_TIMEOUT` | `security.max_timeout` |
| `SECURELAB_RATE_LIMIT_DELAY` | `security.rate_limit_delay` |
| `SECURELAB_ENABLE_SANDBOXING` | `security.enable_sandboxing` |
| `SECURELAB_LOG_LEVEL` | `logging.default_level` |
| `SECURELAB_LOG_DIRECTORY` | `logging.log_directory` |
| `SECURELAB_DB_TYPE` | `database.db_type` |
| `SECURELAB_DB_HOST` | `database.db_host` |
| `SECURELAB_DB_PORT` | `database.db_port` |
| `SECURELAB_DB_NAME` | `database.db_name` |
| `SECURELAB_DB_USER` | `database.db_user` |
| `SECURELAB_DB_PASSWORD` | `database.db_password` |

---

### SecurityConfig

```python
@dataclass
class SecurityConfig:
    max_payload_length: int = 10000
    max_url_length: int = 2048
    max_parameter_count: int = 100
    default_timeout: int = 30
    max_timeout: int = 300            # Hard ceiling: 600s
    rate_limit_delay: float = 1.0
    max_concurrent_requests: int = 10
    allowed_protocols: List[str] = ["http", "https"]
    allowed_ports: List[int] = [80, 443, 8000, 8080, 8443]
    blocked_patterns: List[str] = [...]   # javascript:, data:, file://, etc.
    enable_sandboxing: bool = True
    log_all_requests: bool = True
    sanitize_outputs: bool = True
```

---

### LoggingConfig

```python
@dataclass
class LoggingConfig:
    default_level: str = "INFO"
    console_level: str = "INFO"
    file_level: str = "DEBUG"
    log_directory: str = "logs"
    log_file_pattern: str = "securelab_{date}.log"
    max_log_size: int = 10_485_760    # 10 MB
    backup_count: int = 5
    log_sensitive_data: bool = False
    redact_patterns: List[str] = ["password", "secret", "token", "key", "auth"]
```

---

### ExploitConfig

```python
@dataclass
class ExploitConfig:
    default_max_attempts: int = 10
    default_delay_time: float = 1.0
    default_user_agent: str = "SecureLab-M3/1.0 (Security Research)"
    payload_directory: str = "payloads"
    custom_payload_directory: str = "payloads/custom"
    enable_payload_encoding: bool = True
    save_evidence: bool = True
    evidence_directory: str = "evidence"
    max_evidence_size: int = 5_242_880   # 5 MB
    follow_redirects: bool = True
    verify_ssl: bool = False
    max_redirects: int = 5
    cookie_jar_enabled: bool = True
    generate_reports: bool = True
    report_directory: str = "reports/generated"
    report_formats: List[str] = ["html", "json"]
```

---

### DatabaseConfig

```python
@dataclass
class DatabaseConfig:
    db_type: str = "sqlite"       # sqlite | postgresql | mysql
    db_host: str = "localhost"
    db_port: int = 5432
    db_name: str = "securelab_m3"
    db_user: str = "securelab"
    db_password: str = ""
    sqlite_file: str = "securelab_m3.db"
    pool_size: int = 5
    max_overflow: int = 10
    pool_timeout: int = 30
    encrypt_sensitive_data: bool = True
    auto_backup: bool = True
    backup_directory: str = "backups"
```

---

## Exploit Modules

All exploit modules inherit from `BaseExploit` and implement
`validate_target()` and `execute()`. They share the same constructor
interface: `ExploitClass(target_config, options=None)`.

### Web — XSS

#### `ReflectedXSS`

```python
from exploits.web.xss.reflected_xss import ReflectedXSS
```

| Attribute | Value |
|-----------|-------|
| **Severity** | `MEDIUM` |
| **Description** | Detects and exploits reflected XSS vulnerabilities |

**Techniques:** Parameter reflection testing, context-aware payload generation,
filter bypass detection, header injection, form parameter testing, error page
injection, search functionality exploitation, URL fragment analysis.

```python
exploit = ReflectedXSS(
    target_config={"target_url": "https://target.example.com/search", "target_type": "web"},
    options={"max_attempts": 50, "delay_time": 0.5}
)
results = exploit.run()
```

#### `StoredXSS`

```python
from exploits.web.xss.stored_xss import StoredXSS
```

| Attribute | Value |
|-----------|-------|
| **Severity** | `HIGH` |
| **Description** | Detects and exploits stored XSS vulnerabilities |

**Techniques:** Persistent payload injection into forms, comments, profiles;
storage confirmation; triggered execution detection.

#### `DomXSS`

```python
from exploits.web.xss.dom_xss import DomXSS
```

| Attribute | Value |
|-----------|-------|
| **Severity** | `MEDIUM` |
| **Description** | Detects DOM-based XSS in client-side JavaScript |

**Techniques:** Source/sink analysis, JavaScript static analysis, DOM
manipulation testing, hash/fragment injection.

---

### Web — SQL Injection

#### `UnionBasedSQLInjection`

```python
from exploits.web.sqli.union_based_sqli import UnionBasedSQLInjection
```

| Attribute | Value |
|-----------|-------|
| **Severity** | `CRITICAL` |
| **Description** | Union-based SQL injection with direct data extraction |

**Techniques:** Injection point identification, column count determination,
injectable column detection, database fingerprinting, table/column
enumeration, sample data extraction.

```python
exploit = UnionBasedSQLInjection(
    target_config={"target_url": "https://target.example.com/product?id=1", "target_type": "web"},
    options={"max_attempts": 100}
)
results = exploit.run()
```

#### `BlindSQLInjection`

```python
from exploits.web.sqli.blind_sqli import BlindSQLInjection
```

| Attribute | Value |
|-----------|-------|
| **Severity** | `HIGH` |
| **Description** | Boolean-based blind SQL injection detection and exploitation |

**Techniques:** True/false response differentiation, binary search character
extraction, conditional query crafting.

#### `TimeBasedSQLInjection`

```python
from exploits.web.sqli.time_based_sqli import TimeBasedSQLInjection
```

| Attribute | Value |
|-----------|-------|
| **Severity** | `HIGH` |
| **Description** | Time-based blind SQL injection detection and exploitation |

**Techniques:** Response delay measurement, baseline calibration, SLEEP/
WAITFOR/BENCHMARK detection, multi-DBMS support (MySQL, PostgreSQL, MSSQL).

---

### Web — CSRF

#### `CSRFBypass`

```python
from exploits.web.csrf.csrf_bypass import CSRFBypass
```

| Attribute | Value |
|-----------|-------|
| **Severity** | `MEDIUM` |
| **Description** | CSRF vulnerability detection with protection bypass |

**Techniques:** Form discovery, CSRF token analysis (entropy, reuse,
removal), SameSite cookie analysis, Referer/Origin header testing, direct
submission testing, protection mechanism fingerprinting.

---

### Web — File Upload

#### `ArbitraryUpload`

```python
from exploits.web.file_upload.arbitrary_upload import ArbitraryUpload
```

| Attribute | Value |
|-----------|-------|
| **Severity** | `HIGH` |
| **Description** | Arbitrary file upload vulnerability detection |

**Techniques:** Upload form discovery, content-type validation testing,
file content analysis, path traversal via filenames, server-side execution
testing.

#### `ExtensionBypass`

```python
from exploits.web.file_upload.extension_bypass import ExtensionBypass
```

| Attribute | Value |
|-----------|-------|
| **Severity** | `MEDIUM` |
| **Description** | File extension bypass techniques for upload restrictions |

**Techniques:** Double extensions, null byte injection, case variation,
alternate extensions, content-type mismatch, magic byte manipulation.

---

### Network Exploits

#### `PortScanner`

```python
from exploits.network.port_scanning import PortScanner
```

| Attribute | Value |
|-----------|-------|
| **Severity** | `LOW` |
| **Description** | Comprehensive port scanning and service detection |

**Techniques:** TCP connect scanning, service banner grabbing, common
service identification, configurable port ranges.

#### `ServiceEnumerator`

```python
from exploits.network.service_enumeration import ServiceEnumerator
```

| Attribute | Value |
|-----------|-------|
| **Severity** | `LOW` |
| **Description** | Advanced service enumeration and fingerprinting |

**Techniques:** Version detection, SSL/TLS analysis, protocol-specific
probes (HTTP, SSH, FTP, SMTP), vulnerability correlation.

#### `ProtocolFuzzer`

```python
from exploits.network.protocol_fuzzing import ProtocolFuzzer
```

| Attribute | Value |
|-----------|-------|
| **Severity** | `MEDIUM` |
| **Description** | Protocol-aware fuzzing for vulnerability discovery |

**Techniques:** Intelligent mutation, boundary value testing,
format string probes, protocol state machine fuzzing.

---

### System Exploits

#### `PrivilegeEscalation`

```python
from exploits.system.privilege_escalation import PrivilegeEscalation
```

| Attribute | Value |
|-----------|-------|
| **Severity** | `HIGH` |
| **Description** | Privilege escalation vulnerability analysis |

**Techniques:** SUID/SGID binary discovery, sudo misconfiguration,
writable path analysis, capability enumeration, kernel version checks.

#### `Persistence`

```python
from exploits.system.persistence import Persistence
```

| Attribute | Value |
|-----------|-------|
| **Severity** | `HIGH` |
| **Description** | Persistence mechanism and backdoor analysis |

**Techniques:** Cron job analysis, systemd service enumeration, init script
review, kernel module inspection, shell profile analysis, authorized key
review.

#### `LateralMovement`

```python
from exploits.system.lateral_movement import LateralMovement
```

| Attribute | Value |
|-----------|-------|
| **Severity** | `MEDIUM` |
| **Description** | Lateral movement opportunity analysis |

**Techniques:** Network share discovery, SSH key reuse detection,
credential harvesting indicators, trust relationship mapping.

---

## Convenience Functions

Quick one-call helpers that instantiate the relevant class internally:

### Payload Generation

```python
from exploits.common import generate_xss_payload, generate_sqli_payload, generate_command_injection_payload

xss = generate_xss_payload(target_param="q", encoding=PayloadEncoding.URL)
sqli = generate_sqli_payload(injection_type="union", target_param="id")   # union|boolean|time|error
cmd = generate_command_injection_payload(target_param="host")
```

### Encoding

```python
from exploits.common import url_encode, base64_encode, unicode_encode, create_waf_bypass

encoded = url_encode("<script>alert(1)</script>", double=True)
b64 = base64_encode("' OR 1=1--")
uni = unicode_encode("<img src=x>", double=False)
bypass = create_waf_bypass("<script>alert(1)</script>", waf_type="cloudflare")
```

### Validation

```python
from exploits.common import validate_url, validate_email, validate_sql_input, validate_web_input

url_result = validate_url("https://example.com")
email_result = validate_email("user@example.com")
sql_result = validate_sql_input("'; DROP TABLE users;--")
web_result = validate_web_input("<script>alert(1)</script>")
```

---

## Enumerations Quick-Reference

### PayloadType Values

```
xss_basic, xss_advanced, xss_dom, xss_stored, xss_reflected,
sqli_union, sqli_boolean, sqli_time, sqli_error, sqli_stacked,
cmd_injection, lfi, rfi, csrf, xxe, ssti, ldap, xpath, custom
```

### PayloadEncoding Values

```
none, url, html, base64, hex, unicode, double_url, mixed
```

### EncodingType Values

```
url, url_double, url_unicode,
html_entity, html_entity_decimal, html_entity_hex,
base64, base32, hex, binary, octal,
unicode, unicode_double, utf7, utf16, utf32,
rot13, reverse, case_swap, mixed_case,
char_code, string_concat, comment_injection, whitespace_variation,
parameter_pollution, newline_bypass, tab_bypass, null_byte,
custom
```

### ValidationLevel Values

```
basic, moderate, strict, paranoid
```

### InputType Values

```
url, email, ip_address, hostname, file_path, sql_query,
javascript, html, xml, json, base64, regex,
shell_command, user_agent, http_header, form_data, custom
```

---

## Complete Usage Example

```python
from exploits.common import (
    PayloadGenerator, PayloadConfig, PayloadType, PayloadEncoding,
    AdvancedEncoder, EncodingConfig, EncodingType, EncoderChain,
    AdvancedValidator, ValidationRule, ValidationLevel, InputType
)
from exploits.web.xss.reflected_xss import ReflectedXSS
from config.settings import get_config

# Load framework configuration
config = get_config(environment="development")

# Generate a payload
gen = PayloadGenerator()
payload = gen.generate_payload(PayloadConfig(
    payload_type=PayloadType.XSS_REFLECTED,
    encoding=PayloadEncoding.URL,
    bypass_filters=True,
    randomize=True
))

# Encode through a chain
chain = EncoderChain()
chain.add_encoding(EncodingType.MIXED_CASE)
chain.add_encoding(EncodingType.URL)
obfuscated = chain.encode_chain(payload)

# Validate input
validator = AdvancedValidator(default_level=ValidationLevel.STRICT)
result = validator.validate(obfuscated, ValidationRule(
    input_type=InputType.HTML,
    level=ValidationLevel.STRICT
))
print(f"Threats detected: {result.detected_threats}")

# Run a full exploit
exploit = ReflectedXSS(
    target_config={
        "target_url": "https://testsite.example.com/search",
        "target_type": "web",
        "timeout": 30
    },
    options={
        "max_attempts": 50,
        "delay_time": 0.5,
        "verbose": True
    }
)
results = exploit.run()
print(f"Vulnerability found: {results['results']['vulnerability_found']}")
print(f"Risk level: {results['results']['risk_level']}")
for rec in results['results'].get('recommendations', []):
    print(f"  → {rec}")
```

---

*Generated for SecureLab M3 v2.0.0 · For educational and authorized security research only.*
