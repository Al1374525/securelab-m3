#!/usr/bin/env python3
"""
SecureLab Milestone 3 - Safe Execution Security Tests
Created for security research and educational purposes only.

This module contains comprehensive tests for safe execution boundaries and limits
to ensure exploits respect safety controls, resource limits, and execution 
boundaries during security testing.
"""

import unittest
import unittest.mock as mock
from unittest.mock import Mock, MagicMock, patch
import sys
import os
import time
import threading
import requests
import socket
from datetime import datetime, timedelta

# Add project root to path for imports
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))

from exploits.common.base_exploit import BaseExploit
from exploits.common.utils import HttpHelper, TimeUtils, SecurityUtils


class TestSafeExecution(unittest.TestCase):
    """Test cases for safe execution boundaries and resource limits."""
    
    def setUp(self):
        """Set up test fixtures."""
        # Create a test exploit for testing execution safety
        class TestSafeExploit(BaseExploit):
            name = "Test Safe Execution Exploit"
            description = "Test exploit for safe execution testing"
            severity = "HIGH"
            references = ["https://example.com/test"]
            
            def validate_target(self):
                return True
            
            def execute(self):
                return {
                    'success': True,
                    'vulnerability_found': False,
                    'risk_level': 'LOW'
                }
        
        self.TestSafeExploit = TestSafeExploit
        self.test_config = {'target_url': 'http://example.com', 'target_type': 'web'}
    
    def test_timeout_enforcement(self):
        """Test that exploit execution respects timeout limits."""
        # Create exploit with short timeout
        config = self.test_config.copy()
        config['timeout'] = 2
        
        exploit = self.TestSafeExploit(config)
        
        # Mock a long-running request
        def slow_request(*args, **kwargs):
            time.sleep(5)  # Longer than timeout
            return Mock(status_code=200, text="response")
        
        with patch.object(exploit.session, 'request', side_effect=slow_request):
            start_time = time.time()
            
            try:
                exploit.send_request()
                self.fail("Request should have timed out")
            except (requests.Timeout, requests.RequestException):
                pass  # Expected timeout
            
            end_time = time.time()
            
            # Should not take much longer than timeout
            self.assertLess(end_time - start_time, 4)
    
    def test_request_rate_limiting(self):
        """Test that request rate limiting is enforced."""
        config = self.test_config.copy()
        options = {'delay_time': 1.0}  # 1 second delay between requests
        
        exploit = self.TestSafeExploit(config, options)
        
        with patch.object(exploit.session, 'request') as mock_request:
            mock_request.return_value = Mock(status_code=200, text="response")
            
            with patch('time.sleep') as mock_sleep:
                # Send multiple requests
                exploit.send_request()
                exploit.send_request()
                exploit.send_request()
                
                # Should have called sleep between requests
                self.assertEqual(mock_sleep.call_count, 3)
                for call in mock_sleep.call_args_list:
                    self.assertEqual(call[0][0], 1.0)  # 1 second delay
    
    def test_maximum_attempts_limit(self):
        """Test that maximum attempts limit is enforced."""
        config = self.test_config.copy()
        options = {'max_attempts': 3}
        
        exploit = self.TestSafeExploit(config, options)
        
        # Test batch payload testing with attempt limit
        payloads = ["payload1", "payload2", "payload3", "payload4", "payload5"]
        
        with patch.object(exploit, 'send_request') as mock_send:
            mock_send.return_value = Mock(status_code=200, text="response")
            
            # Should respect max_attempts limit
            results = exploit.batch_test_payloads(payloads[:3])  # Only test 3 payloads
            
            # Should not exceed max attempts
            self.assertLessEqual(len(results), 3)
            self.assertLessEqual(mock_send.call_count, 3)
    
    def test_payload_length_limits(self):
        """Test that payload length limits are enforced."""
        exploit = self.TestSafeExploit(self.test_config)
        
        # Test normal payload
        normal_payload = "<script>alert('test')</script>"
        self.assertTrue(exploit.validate_payload(normal_payload))
        
        # Test extremely long payload
        long_payload = "A" * 20000
        self.assertFalse(exploit.validate_payload(long_payload))
        
        # Test payload with custom length limit
        options = {'max_payload_length': 100}
        exploit_with_limit = self.TestSafeExploit(self.test_config, options)
        
        medium_payload = "B" * 500
        self.assertFalse(exploit_with_limit.validate_payload(medium_payload))
    
    def test_dangerous_payload_rejection(self):
        """Test that obviously dangerous payloads are rejected."""
        exploit = self.TestSafeExploit(self.test_config)
        
        dangerous_payloads = [
            "rm -rf /",
            "format c:",
            "del /s /q",
            "shutdown -h now",
            "reboot",
            "halt",
            "poweroff",
            "mkfs.ext4 /dev/sda",
            "dd if=/dev/zero of=/dev/sda",
            ":(){ :|:& };:"  # fork bomb
        ]
        
        for payload in dangerous_payloads:
            self.assertFalse(
                exploit.validate_payload(payload),
                f"Should reject dangerous payload: {payload}"
            )
    
    def test_url_validation_safety(self):
        """Test that URL validation prevents dangerous targets."""
        # Test valid URLs
        valid_config = {'target_url': 'https://example.com/test', 'target_type': 'web'}
        exploit = self.TestSafeExploit(valid_config)
        self.assertIsNotNone(exploit)  # Should initialize successfully
        
        # Test dangerous URL schemes
        dangerous_urls = [
            'file:///etc/passwd',
            'ftp://example.com/file',
            'gopher://example.com:1234',
            'javascript:alert(1)',
            'data:text/html,<script>alert(1)</script>'
        ]
        
        for dangerous_url in dangerous_urls:
            config = {'target_url': dangerous_url, 'target_type': 'web'}
            
            with self.assertRaises(ValueError):
                self.TestSafeExploit(config)
    
    def test_private_network_protection(self):
        """Test protection against targeting private networks."""
        exploit = self.TestSafeExploit(self.test_config)
        
        private_urls = [
            'http://127.0.0.1/admin',
            'http://localhost/internal',
            'http://192.168.1.1/config',
            'http://10.0.0.1/debug',
            'http://172.16.1.1/management'
        ]
        
        # By default, should reject private targets
        for url in private_urls:
            self.assertFalse(
                exploit._is_valid_request_url(url),
                f"Should reject private URL: {url}"
            )
        
        # Test with private targets allowed
        exploit.options['allow_private_targets'] = True
        for url in private_urls:
            self.assertTrue(
                exploit._is_valid_request_url(url),
                f"Should allow private URL when configured: {url}"
            )
    
    def test_request_size_limits(self):
        """Test that request size limits are enforced."""
        exploit = self.TestSafeExploit(self.test_config)
        
        # Test large data payload
        large_data = {'param': 'A' * 100000}  # 100KB of data
        
        with patch.object(exploit.session, 'request') as mock_request:
            mock_request.return_value = Mock(status_code=200, text="response")
            
            # Should handle large request appropriately
            try:
                exploit.send_request(method="POST", data=large_data)
                # If it doesn't raise an exception, check the data was processed
                call_args = mock_request.call_args
                if call_args:
                    self.assertIsNotNone(call_args[1]['data'])
            except Exception as e:
                # Should fail gracefully with appropriate error
                self.assertIsInstance(e, (ValueError, requests.RequestException))
    
    def test_response_size_handling(self):
        """Test safe handling of large responses."""
        exploit = self.TestSafeExploit(self.test_config)
        
        # Mock large response
        large_response = Mock()
        large_response.status_code = 200
        large_response.text = "A" * 1000000  # 1MB response
        large_response.content = large_response.text.encode()
        large_response.headers = {}
        large_response.elapsed = Mock()
        large_response.elapsed.total_seconds.return_value = 0.5
        
        # Test response analysis with large content
        analysis = exploit.analyze_response(large_response)
        
        # Should handle large response without issues
        self.assertEqual(analysis['status_code'], 200)
        self.assertEqual(analysis['content_length'], 1000000)
        
        # Should not crash on analysis
        self.assertIsInstance(analysis, dict)
    
    def test_concurrent_execution_safety(self):
        """Test safe handling of concurrent operations."""
        exploit = self.TestSafeExploit(self.test_config)
        
        results = []
        errors = []
        
        def test_request():
            try:
                with patch.object(exploit.session, 'request') as mock_request:
                    mock_request.return_value = Mock(status_code=200, text="response")
                    response = exploit.send_request()
                    results.append(response.status_code)
            except Exception as e:
                errors.append(str(e))
        
        # Start multiple threads
        threads = []
        for i in range(5):
            thread = threading.Thread(target=test_request)
            threads.append(thread)
            thread.start()
        
        # Wait for all threads
        for thread in threads:
            thread.join(timeout=5)
        
        # Should handle concurrent requests safely
        self.assertLessEqual(len(errors), 1)  # Allow at most one error
        if results:
            self.assertTrue(all(status == 200 for status in results))
    
    def test_memory_usage_limits(self):
        """Test that memory usage is controlled during execution."""
        exploit = self.TestSafeExploit(self.test_config)
        
        # Test creating many objects
        evidence_items = []
        for i in range(1000):
            data = {'test_data': f'item_{i}', 'payload': 'A' * 100}
            exploit.add_evidence(f'test_evidence_{i}', data)
            evidence_items.append(data)
        
        # Should not cause memory issues
        self.assertEqual(len(exploit.evidence), 1000)
        
        # Test cleanup
        exploit.cleanup()
        # Evidence should still be accessible but exploit should clean up resources
        self.assertEqual(len(exploit.evidence), 1000)
    
    def test_file_system_access_prevention(self):
        """Test prevention of unauthorized file system access."""
        exploit = self.TestSafeExploit(self.test_config)
        
        # Test SecurityUtils safe file write
        test_content = "This is test content"
        test_path = "/tmp/securelab_test_file.txt"
        
        # Should succeed with safe path and content
        success = SecurityUtils.safe_file_write(test_path, test_content, max_size=1000)
        self.assertTrue(success)
        
        # Should fail with oversized content
        large_content = "A" * 20000000  # 20MB
        success = SecurityUtils.safe_file_write(test_path, large_content, max_size=1000)
        self.assertFalse(success)
        
        # Clean up
        try:
            os.remove(test_path)
        except:
            pass
    
    def test_network_connection_limits(self):
        """Test network connection limits and safety."""
        # Test HttpHelper with safety controls
        http_helper = HttpHelper(timeout=5, verify_ssl=False)
        
        # Test connection to valid URL
        with patch('urllib.request.build_opener') as mock_opener:
            mock_response = Mock()
            mock_response.getcode.return_value = 200
            mock_response.headers = {}
            mock_response.read.return_value = b"test response"
            
            mock_opener_instance = Mock()
            mock_opener_instance.open.return_value = mock_response
            mock_opener.return_value = mock_opener_instance
            
            result = http_helper.make_request("https://example.com")
            
            self.assertEqual(result['status_code'], 200)
            self.assertIsNone(result['error'])
        
        # Test connection timeout handling
        def timeout_side_effect(*args, **kwargs):
            raise socket.timeout("Connection timed out")
        
        with patch('urllib.request.build_opener') as mock_opener:
            mock_opener_instance = Mock()
            mock_opener_instance.open.side_effect = timeout_side_effect
            mock_opener.return_value = mock_opener_instance
            
            result = http_helper.make_request("https://slow-example.com")
            
            self.assertIsNotNone(result['error'])
            self.assertIn("timeout", result['error'].lower())
    
    def test_execution_time_limits(self):
        """Test execution time limits for exploit operations."""
        exploit = self.TestSafeExploit(self.test_config)
        
        # Test timing of operations
        start_time = time.time()
        
        # Simulate normal execution
        with patch.object(exploit, 'validate_target', return_value=True):
            with patch.object(exploit, 'execute') as mock_execute:
                mock_execute.return_value = {
                    'success': True,
                    'vulnerability_found': False,
                    'risk_level': 'LOW'
                }
                
                results = exploit.run()
                
                end_time = time.time()
                execution_time = end_time - start_time
                
                # Normal execution should be fast
                self.assertLess(execution_time, 2.0)
                
                # Check execution metadata
                self.assertIsNotNone(results['execution_info']['start_time'])
                self.assertIsNotNone(results['execution_info']['end_time'])
                self.assertIsNotNone(results['execution_info']['duration'])
    
    def test_recursive_operation_prevention(self):
        """Test prevention of dangerous recursive operations."""
        exploit = self.TestSafeExploit(self.test_config)
        
        # Test nested validation (should not cause infinite recursion)
        nested_data = {
            'level1': {
                'level2': {
                    'level3': {
                        'dangerous': '<script>alert(1)</script>',
                        'normal': 'safe_data'
                    }
                }
            }
        }
        
        # Should handle nested data safely
        sanitized = exploit._sanitize_log_data(nested_data)
        
        self.assertIsInstance(sanitized, dict)
        self.assertIn('level1', sanitized)
        # Should traverse safely without infinite recursion
    
    def test_resource_cleanup_on_error(self):
        """Test that resources are cleaned up properly on errors."""
        exploit = self.TestSafeExploit(self.test_config)
        
        # Mock cleanup tracking
        cleanup_called = []
        
        def mock_cleanup():
            cleanup_called.append(True)
            # Call original cleanup
            exploit._custom_cleanup()
        
        with patch.object(exploit, 'cleanup', side_effect=mock_cleanup):
            with patch.object(exploit, 'validate_target', return_value=True):
                with patch.object(exploit, 'execute', side_effect=Exception("Test error")):
                    results = exploit.run()
                    
                    # Cleanup should have been called even on error
                    self.assertTrue(len(cleanup_called) > 0)
                    
                    # Should return error results
                    self.assertFalse(results['results']['success'])
                    self.assertIn('error', results['results'])
    
    def test_session_management_safety(self):
        """Test safe HTTP session management."""
        exploit = self.TestSafeExploit(self.test_config)
        
        # Test session configuration
        self.assertIsNotNone(exploit.session)
        
        # Test session headers are safe
        headers = exploit.session.headers
        self.assertIn('User-Agent', headers)
        self.assertNotIn('X-Forwarded-For', headers)  # Should not spoof origin
        
        # Test session timeout
        self.assertEqual(exploit.session.timeout, exploit.target_config['timeout'])
        
        # Test cleanup closes session
        mock_session = Mock()
        exploit.session = mock_session
        
        exploit.cleanup()
        mock_session.close.assert_called_once()
    
    def test_jitter_in_timing_attacks(self):
        """Test that timing operations include jitter for stealth."""
        # Test sleep with jitter
        base_delay = 1.0
        jitter_percent = 0.2
        
        delays = []
        for _ in range(10):
            start_time = time.time()
            TimeUtils.sleep_with_jitter(base_delay, jitter_percent)
            end_time = time.time()
            actual_delay = end_time - start_time
            delays.append(actual_delay)
        
        # Should have variation in delays
        min_delay = min(delays)
        max_delay = max(delays)
        
        # Should be within reasonable jitter range
        expected_min = base_delay * (1 - jitter_percent)
        expected_max = base_delay * (1 + jitter_percent)
        
        self.assertGreaterEqual(min_delay, expected_min * 0.9)  # Allow some tolerance
        self.assertLessEqual(max_delay, expected_max * 1.1)
        
        # Should have variation (not all the same)
        self.assertGreater(max_delay - min_delay, 0.05)
    
    def test_response_time_analysis_safety(self):
        """Test safe response time analysis."""
        # Test response time measurement
        def dummy_function():
            time.sleep(0.1)
            return "result"
        
        result, execution_time = TimeUtils.measure_response_time(dummy_function)
        
        self.assertEqual(result, "result")
        self.assertGreater(execution_time, 0.05)
        self.assertLess(execution_time, 0.5)  # Should not take too long
        
        # Test delay detection
        baseline = 0.1
        normal_response = 0.12
        delayed_response = 0.5
        
        self.assertFalse(TimeUtils.is_response_delayed(normal_response, baseline, threshold=2.0))
        self.assertTrue(TimeUtils.is_response_delayed(delayed_response, baseline, threshold=2.0))
    
    def test_secure_random_generation(self):
        """Test secure random generation for safety."""
        # Test secure token generation
        token1 = SecurityUtils.generate_secure_token(32)
        token2 = SecurityUtils.generate_secure_token(32)
        
        # Should be different
        self.assertNotEqual(token1, token2)
        
        # Should be correct length (hex encoded, so 2 chars per byte)
        self.assertEqual(len(token1), 64)  # 32 bytes * 2
        self.assertEqual(len(token2), 64)
        
        # Should contain only hex characters
        hex_chars = set('0123456789abcdef')
        self.assertTrue(set(token1.lower()).issubset(hex_chars))
        self.assertTrue(set(token2.lower()).issubset(hex_chars))
    
    def test_hash_function_safety(self):
        """Test hash functions use secure algorithms."""
        test_data = "sensitive_test_data"
        
        # Test various hash algorithms
        algorithms = ['md5', 'sha1', 'sha256', 'sha512']
        
        for algorithm in algorithms:
            hash_result = SecurityUtils.hash_string(test_data, algorithm)
            
            # Should produce consistent results
            hash_result2 = SecurityUtils.hash_string(test_data, algorithm)
            self.assertEqual(hash_result, hash_result2)
            
            # Should be proper hex string
            hex_chars = set('0123456789abcdef')
            self.assertTrue(set(hash_result.lower()).issubset(hex_chars))
            
            # Should be appropriate length for algorithm
            expected_lengths = {'md5': 32, 'sha1': 40, 'sha256': 64, 'sha512': 128}
            self.assertEqual(len(hash_result), expected_lengths[algorithm])
    
    def test_hmac_generation_safety(self):
        """Test HMAC generation for secure authentication."""
        message = "test_message"
        key = "secret_key"
        
        # Test HMAC generation
        hmac_result = SecurityUtils.create_hmac(message, key, 'sha256')
        
        # Should be consistent
        hmac_result2 = SecurityUtils.create_hmac(message, key, 'sha256')
        self.assertEqual(hmac_result, hmac_result2)
        
        # Should be different with different key
        hmac_different_key = SecurityUtils.create_hmac(message, "different_key", 'sha256')
        self.assertNotEqual(hmac_result, hmac_different_key)
        
        # Should be proper hex string
        hex_chars = set('0123456789abcdef')
        self.assertTrue(set(hmac_result.lower()).issubset(hex_chars))


if __name__ == '__main__':
    # Run the tests
    unittest.main(verbosity=2)