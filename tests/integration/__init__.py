#!/usr/bin/env python3
"""
SecureLab Milestone 3 - Integration Tests Package
Created for security research and educational purposes only.

This package contains integration tests for SecureLab M3 exploit modules,
testing module interactions and end-to-end workflows with mocked targets.

Test Modules:
- test_web_exploits: Integration tests for web exploitation modules
- test_network_exploits: Integration tests for network exploitation modules  
- test_system_exploits: Integration tests for system exploitation modules

All tests use mocking to simulate targets and do not perform actual attacks.
"""

# Test module exports for easy importing
from .test_web_exploits import (
    WebExploitsIntegrationTestCase,
    ReflectedXSSIntegrationTests,
    SQLInjectionIntegrationTests,
    FileUploadIntegrationTests,
    CSRFIntegrationTests,
    WebExploitWorkflowTests
)

from .test_network_exploits import (
    NetworkExploitsIntegrationTestCase,
    PortScannerIntegrationTests,
    ServiceEnumerationIntegrationTests,
    ProtocolFuzzingIntegrationTests,
    NetworkExploitWorkflowTests
)

from .test_system_exploits import (
    SystemExploitsIntegrationTestCase,
    PrivilegeEscalationIntegrationTests,
    PersistenceIntegrationTests,
    LateralMovementIntegrationTests,
    SystemExploitWorkflowTests
)

__all__ = [
    # Base test cases
    'WebExploitsIntegrationTestCase',
    'NetworkExploitsIntegrationTestCase', 
    'SystemExploitsIntegrationTestCase',
    
    # Web exploit tests
    'ReflectedXSSIntegrationTests',
    'SQLInjectionIntegrationTests',
    'FileUploadIntegrationTests',
    'CSRFIntegrationTests',
    'WebExploitWorkflowTests',
    
    # Network exploit tests
    'PortScannerIntegrationTests',
    'ServiceEnumerationIntegrationTests',
    'ProtocolFuzzingIntegrationTests',
    'NetworkExploitWorkflowTests',
    
    # System exploit tests
    'PrivilegeEscalationIntegrationTests',
    'PersistenceIntegrationTests',
    'LateralMovementIntegrationTests',
    'SystemExploitWorkflowTests'
]