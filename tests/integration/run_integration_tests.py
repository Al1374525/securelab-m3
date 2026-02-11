#!/usr/bin/env python3
"""
SecureLab Milestone 3 - Integration Test Runner
Created for security research and educational purposes only.

This script runs all integration tests for SecureLab M3 exploit modules.
"""

import unittest
import sys
import os
import logging
from pathlib import Path

# Add project root to path
project_root = Path(__file__).parent.parent.parent
sys.path.insert(0, str(project_root))

# Import test modules
from test_web_exploits import (
    ReflectedXSSIntegrationTests,
    SQLInjectionIntegrationTests,
    FileUploadIntegrationTests,
    CSRFIntegrationTests,
    WebExploitWorkflowTests
)

from test_network_exploits import (
    PortScannerIntegrationTests,
    ServiceEnumerationIntegrationTests,
    ProtocolFuzzingIntegrationTests,
    NetworkExploitWorkflowTests
)

from test_system_exploits import (
    PrivilegeEscalationIntegrationTests,
    PersistenceIntegrationTests,
    LateralMovementIntegrationTests,
    SystemExploitWorkflowTests
)


def setup_logging(level=logging.WARNING):
    """Setup logging configuration for tests."""
    logging.basicConfig(
        level=level,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        handlers=[
            logging.StreamHandler(),
            logging.FileHandler('integration_tests.log')
        ]
    )


def create_test_suite():
    """Create comprehensive test suite for all integration tests."""
    suite = unittest.TestSuite()
    
    # Web exploitation tests
    print("Adding Web Exploitation Tests...")
    suite.addTest(unittest.TestLoader().loadTestsFromTestCase(ReflectedXSSIntegrationTests))
    suite.addTest(unittest.TestLoader().loadTestsFromTestCase(SQLInjectionIntegrationTests))
    suite.addTest(unittest.TestLoader().loadTestsFromTestCase(FileUploadIntegrationTests))
    suite.addTest(unittest.TestLoader().loadTestsFromTestCase(CSRFIntegrationTests))
    suite.addTest(unittest.TestLoader().loadTestsFromTestCase(WebExploitWorkflowTests))
    
    # Network exploitation tests
    print("Adding Network Exploitation Tests...")
    suite.addTest(unittest.TestLoader().loadTestsFromTestCase(PortScannerIntegrationTests))
    suite.addTest(unittest.TestLoader().loadTestsFromTestCase(ServiceEnumerationIntegrationTests))
    suite.addTest(unittest.TestLoader().loadTestsFromTestCase(ProtocolFuzzingIntegrationTests))
    suite.addTest(unittest.TestLoader().loadTestsFromTestCase(NetworkExploitWorkflowTests))
    
    # System exploitation tests
    print("Adding System Exploitation Tests...")
    suite.addTest(unittest.TestLoader().loadTestsFromTestCase(PrivilegeEscalationIntegrationTests))
    suite.addTest(unittest.TestLoader().loadTestsFromTestCase(PersistenceIntegrationTests))
    suite.addTest(unittest.TestLoader().loadTestsFromTestCase(LateralMovementIntegrationTests))
    suite.addTest(unittest.TestLoader().loadTestsFromTestCase(SystemExploitWorkflowTests))
    
    return suite


def run_tests(verbosity=2, log_level=logging.WARNING):
    """Run all integration tests."""
    print("="*60)
    print("SecureLab M3 - Integration Test Runner")
    print("="*60)
    
    # Setup logging
    setup_logging(log_level)
    
    # Create test suite
    suite = create_test_suite()
    
    # Count tests
    test_count = suite.countTestCases()
    print(f"Running {test_count} integration tests...")
    print("-"*60)
    
    # Run tests
    runner = unittest.TextTestRunner(
        verbosity=verbosity,
        buffer=True,
        stream=sys.stdout
    )
    
    start_time = __import__('time').time()
    result = runner.run(suite)
    end_time = __import__('time').time()
    
    # Print summary
    print("\n" + "="*60)
    print("TEST RESULTS SUMMARY")
    print("="*60)
    print(f"Total Tests Run: {result.testsRun}")
    print(f"Successful: {result.testsRun - len(result.failures) - len(result.errors)}")
    print(f"Failures: {len(result.failures)}")
    print(f"Errors: {len(result.errors)}")
    print(f"Skipped: {len(result.skipped) if hasattr(result, 'skipped') else 0}")
    print(f"Execution Time: {end_time - start_time:.2f} seconds")
    print("="*60)
    
    # Print detailed failures if any
    if result.failures:
        print("\nFAILURES:")
        print("-"*40)
        for test, traceback in result.failures:
            print(f"FAIL: {test}")
            print(traceback)
            print("-"*40)
    
    # Print detailed errors if any
    if result.errors:
        print("\nERRORS:")
        print("-"*40)
        for test, traceback in result.errors:
            print(f"ERROR: {test}")
            print(traceback)
            print("-"*40)
    
    # Overall result
    if result.wasSuccessful():
        print("\n✓ ALL TESTS PASSED!")
        return 0
    else:
        print(f"\n✗ TESTS FAILED ({len(result.failures + result.errors)} failures/errors)")
        return 1


def run_specific_category(category):
    """Run tests for a specific category only."""
    suite = unittest.TestSuite()
    
    if category.lower() == 'web':
        print("Running Web Exploitation Tests Only...")
        suite.addTest(unittest.TestLoader().loadTestsFromTestCase(ReflectedXSSIntegrationTests))
        suite.addTest(unittest.TestLoader().loadTestsFromTestCase(SQLInjectionIntegrationTests))
        suite.addTest(unittest.TestLoader().loadTestsFromTestCase(FileUploadIntegrationTests))
        suite.addTest(unittest.TestLoader().loadTestsFromTestCase(CSRFIntegrationTests))
        suite.addTest(unittest.TestLoader().loadTestsFromTestCase(WebExploitWorkflowTests))
        
    elif category.lower() == 'network':
        print("Running Network Exploitation Tests Only...")
        suite.addTest(unittest.TestLoader().loadTestsFromTestCase(PortScannerIntegrationTests))
        suite.addTest(unittest.TestLoader().loadTestsFromTestCase(ServiceEnumerationIntegrationTests))
        suite.addTest(unittest.TestLoader().loadTestsFromTestCase(ProtocolFuzzingIntegrationTests))
        suite.addTest(unittest.TestLoader().loadTestsFromTestCase(NetworkExploitWorkflowTests))
        
    elif category.lower() == 'system':
        print("Running System Exploitation Tests Only...")
        suite.addTest(unittest.TestLoader().loadTestsFromTestCase(PrivilegeEscalationIntegrationTests))
        suite.addTest(unittest.TestLoader().loadTestsFromTestCase(PersistenceIntegrationTests))
        suite.addTest(unittest.TestLoader().loadTestsFromTestCase(LateralMovementIntegrationTests))
        suite.addTest(unittest.TestLoader().loadTestsFromTestCase(SystemExploitWorkflowTests))
        
    else:
        print(f"Unknown category: {category}")
        print("Valid categories: web, network, system")
        return 1
    
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    
    return 0 if result.wasSuccessful() else 1


def main():
    """Main entry point for test runner."""
    import argparse
    
    parser = argparse.ArgumentParser(description='SecureLab M3 Integration Test Runner')
    parser.add_argument('--category', '-c', choices=['web', 'network', 'system'],
                       help='Run tests for specific category only')
    parser.add_argument('--verbose', '-v', action='store_true',
                       help='Increase verbosity of test output')
    parser.add_argument('--debug', '-d', action='store_true',
                       help='Enable debug logging')
    parser.add_argument('--quiet', '-q', action='store_true',
                       help='Reduce test output verbosity')
    
    args = parser.parse_args()
    
    # Set verbosity
    verbosity = 1
    if args.verbose:
        verbosity = 2
    elif args.quiet:
        verbosity = 0
        
    # Set log level
    log_level = logging.WARNING
    if args.debug:
        log_level = logging.DEBUG
        
    # Run specific category or all tests
    if args.category:
        exit_code = run_specific_category(args.category)
    else:
        exit_code = run_tests(verbosity, log_level)
    
    sys.exit(exit_code)


if __name__ == '__main__':
    main()