# SecureLab M3 - Integration Tests

This directory contains integration tests for SecureLab Milestone 3 exploit modules, testing module interactions and end-to-end workflows with mocked targets.

## Overview

Integration tests verify that different components work together correctly:
- Module interactions between exploits and common libraries
- End-to-end exploitation workflows
- Payload generation and encoding integration
- Error handling across module boundaries
- Concurrent operation safety

**IMPORTANT**: All tests use mocking to simulate targets and do NOT perform actual attacks.

## Test Structure

### Web Exploits (`test_web_exploits.py`)
Tests integration of web exploitation modules:
- **ReflectedXSSIntegrationTests**: XSS detection workflows
- **SQLInjectionIntegrationTests**: SQL injection testing workflows  
- **FileUploadIntegrationTests**: File upload vulnerability testing
- **CSRFIntegrationTests**: CSRF bypass testing
- **WebExploitWorkflowTests**: Multi-exploit workflows

### Network Exploits (`test_network_exploits.py`)
Tests integration of network exploitation modules:
- **PortScannerIntegrationTests**: Port scanning workflows
- **ServiceEnumerationIntegrationTests**: Service detection workflows
- **ProtocolFuzzingIntegrationTests**: Protocol fuzzing workflows
- **NetworkExploitWorkflowTests**: Network reconnaissance workflows

### System Exploits (`test_system_exploits.py`)  
Tests integration of system exploitation modules:
- **PrivilegeEscalationIntegrationTests**: Privilege escalation analysis
- **PersistenceIntegrationTests**: Persistence mechanism detection
- **LateralMovementIntegrationTests**: Lateral movement analysis
- **SystemExploitWorkflowTests**: Complete system assessment workflows

## Running Tests

### Run All Integration Tests
```bash
# From tests/integration/ directory
python run_integration_tests.py

# Or using pytest
pytest -v test_*.py
```

### Run Specific Categories
```bash
# Web exploits only
python run_integration_tests.py --category web

# Network exploits only  
python run_integration_tests.py --category network

# System exploits only
python run_integration_tests.py --category system
```

### Run Individual Test Files
```bash
# Web exploits
python -m unittest test_web_exploits.py

# Network exploits
python -m unittest test_network_exploits.py

# System exploits
python -m unittest test_system_exploits.py
```

### Verbose Output
```bash
# Detailed test output
python run_integration_tests.py --verbose

# Debug logging
python run_integration_tests.py --debug

# Quiet mode
python run_integration_tests.py --quiet
```

## Mock Infrastructure

### MockResponse
HTTP response simulation for web tests:
```python
response = MockResponse(200, "Server response", {"Content-Type": "text/html"})
```

### MockSocket
Network socket simulation for network tests:
```python
mock_socket = MockSocket()
mock_socket.data_to_return = b"Banner response"
```

### MockFileSystem
File system simulation for system tests:
```python
mock_fs = MockFileSystem()
mock_fs.add_file("/etc/passwd", "root:x:0:0:...")
```

### MockProcess
Process execution simulation:
```python
result = MockProcess(returncode=0, stdout="Command output")
```

## Test Scenarios

### End-to-End Workflows
- Complete exploitation chains from discovery to evidence collection
- Multi-stage attacks with intermediate validation
- Error recovery and graceful degradation

### Module Integration
- Payload generation → Encoding → Transmission → Analysis
- Validation → Configuration → Execution → Cleanup
- Logging → Evidence collection → Reporting

### Concurrent Operations
- Thread safety in port scanning
- Race condition testing
- Resource cleanup under load

### Error Handling
- Network connectivity failures
- Permission denied scenarios
- Invalid input handling
- Timeout management

## Test Data

Tests use realistic but safe mock data:
- Vulnerability patterns that don't contain actual exploits
- Service banners from common legitimate software
- Network configurations typical of test environments
- File system structures representative of real systems

## Coverage

Integration tests cover:
- ✅ BaseExploit workflow execution
- ✅ PayloadGenerator integration
- ✅ PayloadEncoder integration  
- ✅ HTTP session management
- ✅ Network socket operations
- ✅ File system interactions
- ✅ Process execution mocking
- ✅ Evidence collection
- ✅ Error handling
- ✅ Cleanup procedures

## Best Practices

### Writing Integration Tests
1. **Mock external dependencies** - No real network/file operations
2. **Test realistic scenarios** - Use plausible mock data
3. **Verify workflows** - Test complete end-to-end processes
4. **Check error paths** - Ensure graceful failure handling
5. **Validate cleanup** - Verify resources are properly released

### Mock Design
1. **Behavioral accuracy** - Mocks should behave like real systems
2. **Configurable responses** - Allow testing various scenarios
3. **State tracking** - Track interactions for verification
4. **Performance simulation** - Include realistic delays
5. **Error simulation** - Test failure conditions

## Continuous Integration

Integration tests are designed for CI/CD:
- No external dependencies
- Deterministic results
- Reasonable execution time
- Clear pass/fail criteria
- Detailed failure reporting

## Security Considerations

- Tests never execute real exploits
- All payloads are inert test data
- No network connections to real targets
- File operations are fully mocked
- Process execution is simulated

## Troubleshooting

### Common Issues

**Import Errors**
```bash
# Ensure project root is in Python path
export PYTHONPATH=/path/to/securelab-m3:$PYTHONPATH
```

**Mock Failures**
- Verify mock configurations match expected interfaces
- Check that all external calls are properly mocked
- Ensure mock responses are realistic

**Slow Tests**
- Reduce delay times in test options
- Limit iteration counts for fuzzing tests
- Use smaller test datasets

### Debug Mode
```bash
python run_integration_tests.py --debug
```

This enables detailed logging of:
- Mock interactions
- Test execution flow
- Error conditions
- Performance metrics

## Contributing

When adding integration tests:

1. Follow existing patterns for mock setup
2. Include both positive and negative test cases
3. Test error conditions and edge cases
4. Add appropriate documentation
5. Ensure tests are deterministic and fast
6. Verify all external dependencies are mocked

## Related Documentation

- `../unit/README.md` - Unit test documentation
- `../../exploits/README.md` - Exploit module documentation
- `../../docs/testing.md` - Overall testing strategy