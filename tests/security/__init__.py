#!/usr/bin/env python3
"""
SecureLab Milestone 3 - Security Tests Module
Created for security research and educational purposes only.

This module contains comprehensive security validation tests that ensure
exploits properly validate inputs, sanitize outputs, and respect safety
limits during security testing operations.

Test Modules:
- test_input_validation: Tests for input validation and threat detection
- test_output_sanitization: Tests for output sanitization and encoding
- test_safe_execution: Tests for execution boundaries and resource limits

All tests are designed to verify that the SecureLab framework maintains
proper security controls while performing security research and testing.
"""

__version__ = "1.0.0"
__author__ = "SecureLab M3 Team"

# Import test classes for easier access
from .test_input_validation import TestInputValidation
from .test_output_sanitization import TestOutputSanitization  
from .test_safe_execution import TestSafeExecution

__all__ = [
    'TestInputValidation',
    'TestOutputSanitization',
    'TestSafeExecution'
]