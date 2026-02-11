# SecureLab M3 - Security Validation Tests

## Overview

This directory contains comprehensive security validation tests for the SecureLab M3 framework. These tests ensure that exploits properly validate inputs, sanitize outputs, and respect safety limits during security testing operations.

## Test Modules

### 1. `test_input_validation.py`
Tests for input validation and threat detection to ensure:
- SQL injection detection and prevention
- XSS injection detection and prevention  
- Command injection detection and prevention
- Path traversal detection and prevention
- LDAP injection detection and prevention
- XXE injection detection and prevention
- SSTI injection detection and prevention
- Input length and character validation
- Multi-input batch validation
- Context-aware validation
- Encoding bypass detection
- Resource exhaustion prevention

### 2. `test_output_sanitization.py`
Tests for output sanitization and encoding to ensure:
- HTML output sanitization to prevent XSS
- JSON output safe encoding
- URL output proper encoding
- Base64 output safety
- Exploit log sanitization
- Payload encoding safety
- Error message sanitization
- Response content sanitization
- Evidence and recommendation sanitization
- File upload content sanitization
- Database output sanitization
- Network response sanitization

### 3. `test_safe_execution.py`
Tests for execution boundaries and resource limits to ensure:
- Request timeout enforcement
- Rate limiting between requests
- Maximum attempts limits
- Payload length restrictions
- Dangerous payload rejection
- URL validation safety
- Private network protection
- Request and response size limits
- Concurrent execution safety
- Memory usage controls
- File system access prevention
- Network connection limits
- Execution time boundaries
- Resource cleanup on errors
- Session management safety
- Timing attack jitter
- Secure random generation
- Hash function safety

## Running the Tests

### Using the Custom Runner

```bash
# Run all security tests
python tests/security/run_security_tests.py

# Run with verbose output
python tests/security/run_security_tests.py --verbose

# Run only specific module
python tests/security/run_security_tests.py --module input_validation
python tests/security/run_security_tests.py --module output_sanitization
python tests/security/run_security_tests.py --module safe_execution

# Run tests matching a pattern
python tests/security/run_security_tests.py --pattern "*injection*"
```

### Using Standard unittest

```bash
# Run individual test modules
python -m unittest tests.security.test_input_validation
python -m unittest tests.security.test_output_sanitization
python -m unittest tests.security.test_safe_execution

# Run specific test cases
python -m unittest tests.security.test_input_validation.TestInputValidation.test_sql_injection_detection
```

### Using pytest (if available)

```bash
# Run all security tests
pytest tests/security/ -v

# Run specific test file
pytest tests/security/test_input_validation.py -v

# Run with coverage
pytest tests/security/ --cov=exploits.common --cov-report=html
```

## Test Results Interpretation

### Passing Tests ✅
When security tests pass, it indicates:
- Security controls are functioning properly
- Input validation is working correctly
- Output sanitization is functioning
- Execution boundaries are being respected
- Framework is ready for security testing

### Failing Tests ❌
When security tests fail, it indicates:
- Security gaps that need attention
- Incomplete validation implementations
- Missing sanitization functions
- Weak execution controls
- **This is by design** - tests should fail if security is inadequate

### Expected Test Behavior

The security tests are designed to be **strict** and may initially fail. This is intentional and indicates:

1. **Comprehensive Coverage**: Tests cover edge cases and advanced attack vectors
2. **Real-world Scenarios**: Tests simulate actual attack payloads
3. **Security-first Design**: Tests enforce high security standards
4. **Gap Identification**: Failing tests highlight areas needing improvement

## Current Test Status

As of implementation:
- ✅ Test framework is complete and functional
- ✅ All three test modules are implemented
- ✅ Custom test runner is working
- ⚠️ Some validation tests fail (expected - identifies gaps)
- ✅ Basic security controls are validated
- ✅ Framework integration is tested

## Security Test Categories

### Input Validation Tests
- **Threat Detection**: SQL injection, XSS, command injection, path traversal
- **Data Validation**: Length limits, character filtering, format validation
- **Context Awareness**: User roles, trust levels, session validation
- **Batch Processing**: Multiple input validation and scoring
- **Bypass Detection**: Encoding bypasses, obfuscation attempts

### Output Sanitization Tests
- **XSS Prevention**: HTML escaping, tag removal, attribute sanitization
- **Data Encoding**: JSON, URL, Base64, hex encoding safety
- **Information Disclosure**: Sensitive data redaction in logs/outputs
- **Error Handling**: Safe error messages without information leakage
- **Content Safety**: File uploads, database results, network responses

### Safe Execution Tests
- **Resource Limits**: Memory, CPU, network, file system constraints
- **Time Boundaries**: Request timeouts, execution limits, rate limiting
- **Payload Safety**: Dangerous command rejection, length limits
- **Network Security**: Private network protection, URL validation
- **Session Management**: HTTP session safety, cleanup procedures
- **Randomization**: Secure token generation, timing jitter

## Implementation Standards

### Test Design Principles
1. **Fail-safe Testing**: Tests should fail if security is inadequate
2. **Real Attack Vectors**: Use actual attack payloads and techniques  
3. **Edge Case Coverage**: Test boundary conditions and unusual inputs
4. **Performance Impact**: Verify security doesn't break functionality
5. **Integration Testing**: Test security in realistic scenarios

### Security Requirements
1. **Input Validation**: All inputs must be validated and sanitized
2. **Output Encoding**: All outputs must be properly encoded
3. **Execution Limits**: All operations must respect safety boundaries
4. **Error Handling**: Errors must not leak sensitive information
5. **Audit Logging**: Security events must be logged safely

## Maintenance

### Adding New Tests
When adding new security tests:
1. Follow existing test patterns and naming conventions
2. Include both positive and negative test cases
3. Test realistic attack scenarios
4. Verify both functional and security aspects
5. Update this documentation

### Updating Tests
When updating existing tests:
1. Ensure backward compatibility
2. Document changes and reasons
3. Verify all related tests still pass
4. Update security recommendations as needed

## Security Recommendations

Based on test results:

### For Developers
1. Review failing tests to understand security gaps
2. Implement missing validation and sanitization
3. Follow security-first development practices
4. Run security tests before each release
5. Address test failures before production deployment

### For Security Researchers
1. Use these tests to validate exploit safety
2. Add new tests for discovered attack vectors
3. Contribute improvements to validation logic
4. Share findings with the development team

### For Operations
1. Run security tests in CI/CD pipeline
2. Monitor test results for security regressions
3. Ensure all security tests pass before deployment
4. Maintain test coverage metrics

## References

- [OWASP Input Validation Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html)
- [OWASP Cross Site Scripting Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)
- [OWASP SQL Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)
- [NIST Secure Software Development Framework](https://csrc.nist.gov/Projects/ssdf)

## Contact

For questions about security tests or to report security issues:
- Create an issue in the SecureLab M3 repository
- Follow responsible disclosure practices
- Include test results and reproduction steps