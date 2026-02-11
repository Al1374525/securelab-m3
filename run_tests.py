#!/usr/bin/env python3
"""
SecureLab Milestone 3 - Test Runner
Created for security research and educational purposes only.

This script runs all unit tests for the SecureLab M3 framework and provides
a comprehensive test report with coverage statistics.
"""

import unittest
import sys
import os
from pathlib import Path

# Add the project root to Python path
project_root = Path(__file__).parent
sys.path.insert(0, str(project_root))

# Import test modules
from tests.unit import test_exploits, test_payloads, test_utils


def run_test_suite(test_module, module_name):
    """
    Run tests for a specific module and return results.
    
    Args:
        test_module: The test module to run
        module_name: Name of the module for reporting
        
    Returns:
        Tuple: (test_count, failures, errors, success_rate)
    """
    print(f"\n{'='*60}")
    print(f"Running {module_name} Tests")
    print('='*60)
    
    # Create test suite
    loader = unittest.TestLoader()
    suite = loader.loadTestsFromModule(test_module)
    
    # Run tests with verbose output
    runner = unittest.TextTestRunner(verbosity=2, stream=sys.stdout)
    result = runner.run(suite)
    
    # Calculate statistics
    test_count = result.testsRun
    failures = len(result.failures)
    errors = len(result.errors)
    successes = test_count - failures - errors
    success_rate = (successes / test_count * 100) if test_count > 0 else 0
    
    print(f"\n{module_name} Results:")
    print(f"  Total Tests: {test_count}")
    print(f"  Passed: {successes}")
    print(f"  Failed: {failures}")
    print(f"  Errors: {errors}")
    print(f"  Success Rate: {success_rate:.1f}%")
    
    return test_count, failures, errors, success_rate


def print_failure_summary(test_module, module_name):
    """Print detailed failure summary for a module."""
    print(f"\n{module_name} Failure Details:")
    print("-" * 40)
    
    # Run tests again to capture detailed results
    loader = unittest.TestLoader()
    suite = loader.loadTestsFromModule(test_module)
    
    # Use a custom result class to capture details
    result = unittest.TestResult()
    suite.run(result)
    
    if result.failures:
        print(f"\nFAILURES ({len(result.failures)}):")
        for test, traceback in result.failures:
            print(f"  • {test}")
            # Print first line of traceback for context
            first_line = traceback.split('\n')[0] if traceback else "No details"
            print(f"    {first_line}")
    
    if result.errors:
        print(f"\nERRORS ({len(result.errors)}):")
        for test, traceback in result.errors:
            print(f"  • {test}")
            # Print first line of traceback for context
            first_line = traceback.split('\n')[0] if traceback else "No details"
            print(f"    {first_line}")


def main():
    """Main test runner function."""
    print("SecureLab Milestone 3 - Comprehensive Test Suite")
    print("=" * 60)
    print("Running unit tests for all SecureLab M3 modules...")
    
    # Test modules to run
    test_modules = [
        (test_utils, "Utils Module"),
        (test_payloads, "Payloads Module"), 
        (test_exploits, "Exploits Module")
    ]
    
    total_tests = 0
    total_failures = 0
    total_errors = 0
    module_results = []
    
    # Run each test module
    for module, name in test_modules:
        try:
            test_count, failures, errors, success_rate = run_test_suite(module, name)
            total_tests += test_count
            total_failures += failures
            total_errors += errors
            module_results.append((name, test_count, failures, errors, success_rate))
        except Exception as e:
            print(f"Error running {name} tests: {e}")
            module_results.append((name, 0, 0, 1, 0.0))
    
    # Print overall summary
    print("\n" + "="*60)
    print("OVERALL TEST SUMMARY")
    print("="*60)
    
    overall_successes = total_tests - total_failures - total_errors
    overall_success_rate = (overall_successes / total_tests * 100) if total_tests > 0 else 0
    
    print(f"Total Tests Run: {total_tests}")
    print(f"Passed: {overall_successes}")
    print(f"Failed: {total_failures}")
    print(f"Errors: {total_errors}")
    print(f"Overall Success Rate: {overall_success_rate:.1f}%")
    
    # Print module breakdown
    print(f"\nModule Breakdown:")
    print("-" * 60)
    for name, tests, failures, errors, success_rate in module_results:
        status = "✓" if failures == 0 and errors == 0 else "✗"
        print(f"{status} {name:<20} {tests:>3} tests, {success_rate:>5.1f}% success")
    
    # Print recommendations
    print(f"\nRecommendations:")
    print("-" * 20)
    if total_failures > 0 or total_errors > 0:
        print("• Review failed tests and fix underlying issues")
        print("• Some test failures may indicate implementation bugs")
        print("• Consider updating tests if implementation has changed")
        
        # Print failure details for modules with issues
        for module, name in test_modules:
            loader = unittest.TestLoader()
            suite = loader.loadTestsFromModule(module)
            result = unittest.TestResult()
            suite.run(result)
            
            if result.failures or result.errors:
                print_failure_summary(module, name)
    else:
        print("• All tests passed! Framework is ready for use")
        print("• Consider adding integration tests for complete coverage")
        print("• Regular test runs recommended during development")
    
    # Return exit code
    exit_code = 1 if total_failures > 0 or total_errors > 0 else 0
    
    print(f"\nTest run completed with exit code: {exit_code}")
    return exit_code


if __name__ == "__main__":
    sys.exit(main())