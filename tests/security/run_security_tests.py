#!/usr/bin/env python3
"""
SecureLab Milestone 3 - Security Tests Runner
Created for security research and educational purposes only.

This script runs comprehensive security validation tests to ensure that
the SecureLab framework maintains proper security controls during testing.

Usage:
    python run_security_tests.py [--verbose] [--module MODULE_NAME] [--pattern PATTERN]

Examples:
    # Run all security tests
    python run_security_tests.py
    
    # Run with verbose output
    python run_security_tests.py --verbose
    
    # Run only input validation tests
    python run_security_tests.py --module input_validation
    
    # Run tests matching a pattern
    python run_security_tests.py --pattern "*injection*"
"""

import sys
import os
import unittest
import argparse
import time
from datetime import datetime
from typing import List, Optional

# Add project root to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))


class SecurityTestRunner:
    """Enhanced test runner for security validation tests."""
    
    def __init__(self, verbosity: int = 1):
        """
        Initialize the test runner.
        
        Args:
            verbosity (int): Test output verbosity level (0-2)
        """
        self.verbosity = verbosity
        self.start_time = None
        self.end_time = None
        self.results = None
        
    def discover_tests(self, module_name: Optional[str] = None, 
                      pattern: Optional[str] = None) -> unittest.TestSuite:
        """
        Discover and load security tests.
        
        Args:
            module_name (str, optional): Specific module to test
            pattern (str, optional): Test pattern to match
            
        Returns:
            unittest.TestSuite: Test suite containing discovered tests
        """
        loader = unittest.TestLoader()
        suite = unittest.TestSuite()
        
        # Define available test modules
        test_modules = {
            'input_validation': 'test_input_validation',
            'output_sanitization': 'test_output_sanitization', 
            'safe_execution': 'test_safe_execution'
        }
        
        # Current directory (security tests)
        test_dir = os.path.dirname(os.path.abspath(__file__))
        
        if module_name:
            # Load specific module
            if module_name in test_modules:
                module_file = test_modules[module_name]
                module_path = os.path.join(test_dir, f"{module_file}.py")
                if os.path.exists(module_path):
                    discovered = loader.discover(test_dir, pattern=f"{module_file}.py")
                    suite.addTest(discovered)
                else:
                    print(f"Error: Test module '{module_name}' not found")
                    return unittest.TestSuite()
            else:
                print(f"Error: Unknown module '{module_name}'. Available: {list(test_modules.keys())}")
                return unittest.TestSuite()
        else:
            # Load all security tests
            if pattern:
                discovered = loader.discover(test_dir, pattern=pattern)
            else:
                discovered = loader.discover(test_dir, pattern="test_*.py")
            suite.addTest(discovered)
        
        return suite
    
    def run_tests(self, test_suite: unittest.TestSuite) -> unittest.TestResult:
        """
        Run the test suite with enhanced reporting.
        
        Args:
            test_suite (unittest.TestSuite): Tests to run
            
        Returns:
            unittest.TestResult: Test execution results
        """
        print("=" * 70)
        print("SecureLab M3 - Security Validation Tests")
        print("=" * 70)
        print(f"Started at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"Python version: {sys.version}")
        print(f"Test directory: {os.path.dirname(os.path.abspath(__file__))}")
        print()
        
        # Create test runner
        runner = unittest.TextTestRunner(
            verbosity=self.verbosity,
            stream=sys.stdout,
            buffer=True,
            failfast=False
        )
        
        # Record start time
        self.start_time = time.time()
        
        # Run tests
        self.results = runner.run(test_suite)
        
        # Record end time
        self.end_time = time.time()
        
        return self.results
    
    def print_summary(self):
        """Print detailed test execution summary."""
        if not self.results:
            return
        
        duration = self.end_time - self.start_time if self.end_time and self.start_time else 0
        
        print("\n" + "=" * 70)
        print("SECURITY TEST SUMMARY")
        print("=" * 70)
        
        print(f"Tests run: {self.results.testsRun}")
        print(f"Failures: {len(self.results.failures)}")
        print(f"Errors: {len(self.results.errors)}")
        print(f"Skipped: {len(self.results.skipped) if hasattr(self.results, 'skipped') else 0}")
        print(f"Duration: {duration:.2f} seconds")
        print()
        
        # Calculate success rate
        total_tests = self.results.testsRun
        failed_tests = len(self.results.failures) + len(self.results.errors)
        success_rate = ((total_tests - failed_tests) / total_tests * 100) if total_tests > 0 else 0
        
        print(f"Success rate: {success_rate:.1f}%")
        
        # Status indicator
        if failed_tests == 0:
            print("Status: ✅ ALL SECURITY TESTS PASSED")
        else:
            print(f"Status: ❌ {failed_tests} SECURITY TEST(S) FAILED")
        
        # Detailed failure/error reporting
        if self.results.failures:
            print("\n" + "-" * 50)
            print("FAILURES:")
            print("-" * 50)
            for test, traceback in self.results.failures:
                print(f"\n❌ {test}")
                if self.verbosity > 1:
                    print(traceback)
                else:
                    # Show just the assertion error
                    lines = traceback.split('\n')
                    for line in lines:
                        if 'AssertionError' in line:
                            print(f"   {line.strip()}")
                            break
        
        if self.results.errors:
            print("\n" + "-" * 50)
            print("ERRORS:")
            print("-" * 50)
            for test, traceback in self.results.errors:
                print(f"\n💥 {test}")
                if self.verbosity > 1:
                    print(traceback)
                else:
                    # Show just the error type
                    lines = traceback.split('\n')
                    for line in lines:
                        if 'Error:' in line or 'Exception:' in line:
                            print(f"   {line.strip()}")
                            break
        
        # Security-specific recommendations
        print("\n" + "-" * 50)
        print("SECURITY RECOMMENDATIONS:")
        print("-" * 50)
        
        if failed_tests == 0:
            print("✅ All security controls are functioning properly")
            print("✅ Input validation is working correctly")  
            print("✅ Output sanitization is functioning")
            print("✅ Execution boundaries are being respected")
            print("✅ Framework is ready for security testing")
        else:
            print("⚠️  Some security controls need attention:")
            if any("validation" in str(failure[0]).lower() for failure in self.results.failures):
                print("   - Review input validation implementations")
            if any("sanitization" in str(failure[0]).lower() for failure in self.results.failures):
                print("   - Check output sanitization functions")
            if any("execution" in str(failure[0]).lower() for failure in self.results.failures):
                print("   - Verify execution safety controls")
            print("   - Fix failing tests before production use")
        
        print("\n" + "=" * 70)


def main():
    """Main entry point for security test runner."""
    parser = argparse.ArgumentParser(
        description="Run SecureLab M3 security validation tests",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s                              # Run all security tests
  %(prog)s --verbose                    # Run with detailed output
  %(prog)s --module input_validation    # Run only input validation tests
  %(prog)s --pattern "*injection*"      # Run tests matching pattern
        """
    )
    
    parser.add_argument(
        '--verbose', '-v',
        action='store_true',
        help='Enable verbose test output'
    )
    
    parser.add_argument(
        '--module', '-m',
        choices=['input_validation', 'output_sanitization', 'safe_execution'],
        help='Run tests for specific module only'
    )
    
    parser.add_argument(
        '--pattern', '-p',
        help='Run tests matching the given pattern'
    )
    
    parser.add_argument(
        '--quiet', '-q',
        action='store_true',
        help='Minimal output (errors only)'
    )
    
    args = parser.parse_args()
    
    # Determine verbosity level
    if args.quiet:
        verbosity = 0
    elif args.verbose:
        verbosity = 2
    else:
        verbosity = 1
    
    # Create test runner
    runner = SecurityTestRunner(verbosity=verbosity)
    
    try:
        # Discover tests
        test_suite = runner.discover_tests(args.module, args.pattern)
        
        if test_suite.countTestCases() == 0:
            print("No tests found matching the criteria.")
            sys.exit(1)
        
        # Run tests
        results = runner.run_tests(test_suite)
        
        # Print summary
        runner.print_summary()
        
        # Exit with appropriate code
        if results.failures or results.errors:
            sys.exit(1)
        else:
            sys.exit(0)
            
    except KeyboardInterrupt:
        print("\n\nTest execution interrupted by user.")
        sys.exit(130)
    except Exception as e:
        print(f"\nError running tests: {e}")
        if verbosity > 1:
            import traceback
            traceback.print_exc()
        sys.exit(1)


if __name__ == '__main__':
    main()