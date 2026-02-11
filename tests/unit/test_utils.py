#!/usr/bin/env python3
"""
SecureLab Milestone 3 - Unit Tests for Utility Functions
Created for security research and educational purposes only.

This module contains comprehensive unit tests for utility functions
in the utils module to ensure proper functionality and security.
"""

import unittest
import unittest.mock as mock
from unittest.mock import Mock, MagicMock, patch, mock_open
import urllib.request
import urllib.error
import socket
import ssl
import time
import hashlib
import hmac
import base64
import secrets
from pathlib import Path
from typing import Dict, List, Any, Optional

# Import modules to test
import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))

from exploits.common.utils import (
    InputValidator, HttpHelper, PayloadEncoder, SecurityUtils, TimeUtils,
    get_http_helper
)


class TestInputValidator(unittest.TestCase):
    """Test cases for InputValidator class."""
    
    def test_is_valid_url_valid_urls(self):
        """Test URL validation with valid URLs."""
        valid_urls = [
            'http://example.com',
            'https://example.com',
            'http://192.168.1.1',
            'https://subdomain.example.com:8080',
            'http://example.com/path/to/resource',
            'https://example.com/path?param=value&other=test',
            'http://user@example.com/path',
            'https://example.com:443/secure/path'
        ]
        
        for url in valid_urls:
            with self.subTest(url=url):
                self.assertTrue(InputValidator.is_valid_url(url), 
                               f"URL should be valid: {url}")
    
    def test_is_valid_url_invalid_urls(self):
        """Test URL validation with invalid URLs."""
        invalid_urls = [
            '',                              # Empty string
            'not-a-url',                    # Not a URL
            'ftp://example.com',           # Invalid scheme
            'file:///etc/passwd',          # Dangerous scheme
            'javascript:alert(1)',         # XSS attempt
            'data:text/html,<script>',     # Data URL
            'gopher://example.com',        # Unusual scheme
            'http://',                     # Missing netloc
            'https://',                    # Missing netloc
            'http://.',                    # Invalid netloc
            None                           # None value
        ]
        
        for url in invalid_urls:
            with self.subTest(url=url):
                self.assertFalse(InputValidator.is_valid_url(url), 
                                f"URL should be invalid: {url}")
    
    def test_is_valid_url_custom_schemes(self):
        """Test URL validation with custom allowed schemes."""
        url = 'ftp://example.com/file.txt'
        
        # Should be invalid with default schemes
        self.assertFalse(InputValidator.is_valid_url(url))
        
        # Should be valid with FTP allowed
        self.assertTrue(InputValidator.is_valid_url(url, ['http', 'https', 'ftp']))
    
    def test_is_valid_url_dangerous_patterns(self):
        """Test URL validation rejects dangerous patterns."""
        dangerous_urls = [
            'http://example.com/javascript:alert(1)',
            'https://example.com/?payload=<script>',
            'http://example.com/../../etc/passwd',
            'https://example.com/null%00bypass'
        ]
        
        for url in dangerous_urls:
            with self.subTest(url=url):
                self.assertFalse(InputValidator.is_valid_url(url), 
                                f"Dangerous URL should be rejected: {url}")
    
    def test_sanitize_string_basic(self):
        """Test basic string sanitization."""
        # Test control character removal
        input_str = "test\x00\x01\x02string\x7f\x80\x9f"
        result = InputValidator.sanitize_string(input_str)
        
        self.assertNotIn('\x00', result)
        self.assertNotIn('\x01', result)
        self.assertNotIn('\x02', result)
        self.assertNotIn('\x7f', result)
        self.assertNotIn('\x80', result)
        self.assertNotIn('\x9f', result)
        self.assertEqual(result, "teststring")
    
    def test_sanitize_string_length_limit(self):
        """Test string length limiting."""
        long_string = "a" * 2000
        result = InputValidator.sanitize_string(long_string, max_length=100)
        
        self.assertEqual(len(result), 100)
        self.assertTrue(result.startswith("aaa"))
    
    def test_sanitize_string_html_disallowed(self):
        """Test HTML sanitization when not allowed."""
        html_string = '<script>alert("XSS")</script>Normal text<img onerror=alert(1)>'
        result = InputValidator.sanitize_string(html_string, allow_html=False)
        
        self.assertNotIn('<script>', result)
        self.assertNotIn('</script>', result)
        self.assertNotIn('onerror', result)
        self.assertNotIn('javascript:', result)
        self.assertIn('Normal text', result)
    
    def test_sanitize_string_html_allowed(self):
        """Test string sanitization when HTML is allowed."""
        html_string = '<div>Safe HTML</div><script>alert("XSS")</script>'
        result = InputValidator.sanitize_string(html_string, allow_html=True)
        
        # Should keep safe HTML but still remove dangerous content
        self.assertIn('<div>Safe HTML</div>', result)
        # Dangerous content should still be removed
        self.assertNotIn('<script>', result)
        self.assertNotIn('alert', result)
    
    def test_sanitize_string_non_string_input(self):
        """Test string sanitization with non-string input."""
        inputs = [123, 45.67, True, None, ['list'], {'dict': 'value'}]
        
        for input_val in inputs:
            with self.subTest(input=input_val):
                result = InputValidator.sanitize_string(input_val)
                self.assertIsInstance(result, str)
                self.assertEqual(result, str(input_val))
    
    def test_is_valid_ip_valid_ips(self):
        """Test IP validation with valid IP addresses."""
        valid_ips = [
            '127.0.0.1',
            '192.168.1.1',
            '10.0.0.1',
            '172.16.0.1',
            '8.8.8.8',
            '255.255.255.255',
            '0.0.0.0'
        ]
        
        for ip in valid_ips:
            with self.subTest(ip=ip):
                self.assertTrue(InputValidator.is_valid_ip(ip), 
                               f"IP should be valid: {ip}")
    
    def test_is_valid_ip_invalid_ips(self):
        """Test IP validation with invalid IP addresses."""
        invalid_ips = [
            '',                    # Empty string
            'not-an-ip',          # Not an IP
            '256.256.256.256',    # Out of range
            '192.168.1',          # Incomplete
            '192.168.1.1.1',      # Too many octets
            '192.168.01.1',       # Leading zeros
            '192.168.-1.1',       # Negative number
            None                   # None value
        ]
        
        for ip in invalid_ips:
            with self.subTest(ip=ip):
                self.assertFalse(InputValidator.is_valid_ip(ip), 
                                f"IP should be invalid: {ip}")
    
    def test_is_valid_port_valid_ports(self):
        """Test port validation with valid ports."""
        valid_ports = [
            1, 22, 80, 443, 8080, 65535,  # Integers
            "1", "80", "443", "65535"      # Strings
        ]
        
        for port in valid_ports:
            with self.subTest(port=port):
                self.assertTrue(InputValidator.is_valid_port(port), 
                               f"Port should be valid: {port}")
    
    def test_is_valid_port_invalid_ports(self):
        """Test port validation with invalid ports."""
        invalid_ports = [
            0, -1, 65536, 100000,          # Out of range
            "0", "-1", "65536",            # String out of range
            "not-a-number", "", None,      # Invalid types
            3.14                           # Float
        ]
        
        for port in invalid_ports:
            with self.subTest(port=port):
                self.assertFalse(InputValidator.is_valid_port(port), 
                                f"Port should be invalid: {port}")
    
    def test_validate_payload_valid_payloads(self):
        """Test payload validation with valid payloads."""
        valid_payloads = [
            "<script>alert('XSS')</script>",
            "' UNION SELECT * FROM users--",
            "$(whoami)",
            "../../../etc/passwd",
            "normal text string"
        ]
        
        for payload in valid_payloads:
            with self.subTest(payload=payload):
                self.assertTrue(InputValidator.validate_payload(payload), 
                               f"Payload should be valid: {payload}")
    
    def test_validate_payload_invalid_payloads(self):
        """Test payload validation with dangerous payloads."""
        dangerous_payloads = [
            "rm -rf /",                    # Destructive command
            "format c:",                   # Windows format
            "del /s /q C:\\",              # Windows delete
            "shutdown -h now",             # System shutdown
            ":(){ :|:& };:",               # Fork bomb
            "mkfs.ext4 /dev/sda1",        # Format filesystem
            123                            # Non-string type
        ]
        
        for payload in dangerous_payloads:
            with self.subTest(payload=payload):
                self.assertFalse(InputValidator.validate_payload(payload), 
                                f"Dangerous payload should be rejected: {payload}")
    
    def test_validate_payload_length_limit(self):
        """Test payload length validation."""
        # Valid length
        normal_payload = "a" * 1000
        self.assertTrue(InputValidator.validate_payload(normal_payload))
        
        # Exceeds default limit
        long_payload = "a" * 20000
        self.assertFalse(InputValidator.validate_payload(long_payload))
        
        # Custom limit
        medium_payload = "a" * 500
        self.assertTrue(InputValidator.validate_payload(medium_payload, max_length=1000))
        self.assertFalse(InputValidator.validate_payload(medium_payload, max_length=100))


class TestHttpHelper(unittest.TestCase):
    """Test cases for HttpHelper class."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.http_helper = HttpHelper(timeout=10, user_agent="Test Agent", verify_ssl=False)
    
    def test_initialization_defaults(self):
        """Test HttpHelper initialization with defaults."""
        helper = HttpHelper()
        
        self.assertEqual(helper.timeout, 30)
        self.assertEqual(helper.user_agent, 'SecureLab-M3/1.0 (Security Research)')
        self.assertFalse(helper.verify_ssl)
        self.assertEqual(helper.session_cookies, {})
        self.assertIsNotNone(helper.ssl_context)
    
    def test_initialization_custom_params(self):
        """Test HttpHelper initialization with custom parameters."""
        helper = HttpHelper(timeout=60, user_agent="Custom Agent", verify_ssl=True)
        
        self.assertEqual(helper.timeout, 60)
        self.assertEqual(helper.user_agent, "Custom Agent")
        self.assertTrue(helper.verify_ssl)
    
    @patch('urllib.request.build_opener')
    @patch('urllib.request.Request')
    def test_make_request_get_success(self, mock_request_class, mock_opener):
        """Test successful GET request."""
        # Mock response
        mock_response = Mock()
        mock_response.getcode.return_value = 200
        mock_response.headers = {'Content-Type': 'text/html'}
        mock_response.read.return_value = b"<html>Success</html>"
        
        # Mock opener
        mock_opener_instance = Mock()
        mock_opener_instance.open.return_value = mock_response
        mock_opener.return_value = mock_opener_instance
        
        result = self.http_helper.make_request('http://example.com')
        
        self.assertEqual(result['status_code'], 200)
        self.assertEqual(result['content'], "<html>Success</html>")
        self.assertEqual(result['content_length'], len("<html>Success</html>"))
        self.assertIsNone(result['error'])
        self.assertGreater(result['response_time'], 0)
    
    @patch('urllib.request.build_opener')
    def test_make_request_invalid_url(self, mock_opener):
        """Test request with invalid URL."""
        with self.assertRaises(ValueError) as context:
            self.http_helper.make_request('invalid-url')
        
        self.assertIn("Invalid URL", str(context.exception))
    
    @patch('urllib.request.build_opener')
    @patch('urllib.request.Request')
    def test_make_request_post_with_data(self, mock_request_class, mock_opener):
        """Test POST request with data."""
        # Mock response
        mock_response = Mock()
        mock_response.getcode.return_value = 201
        mock_response.headers = {'Content-Type': 'application/json'}
        mock_response.read.return_value = b'{"status": "created"}'
        
        mock_opener_instance = Mock()
        mock_opener_instance.open.return_value = mock_response
        mock_opener.return_value = mock_opener_instance
        
        test_data = {'username': 'test', 'password': 'secret'}
        result = self.http_helper.make_request(
            'http://example.com/login', 
            method='POST', 
            data=test_data
        )
        
        self.assertEqual(result['status_code'], 201)
        self.assertEqual(result['content'], '{"status": "created"}')
        
        # Verify request was created with POST method
        mock_request_instance = mock_request_class.return_value
        self.assertEqual(mock_request_instance.get_method(), 'POST')
    
    @patch('urllib.request.build_opener')
    @patch('urllib.request.Request')
    def test_make_request_custom_headers(self, mock_request_class, mock_opener):
        """Test request with custom headers."""
        mock_response = Mock()
        mock_response.getcode.return_value = 200
        mock_response.headers = {}
        mock_response.read.return_value = b"response"
        
        mock_opener_instance = Mock()
        mock_opener_instance.open.return_value = mock_response
        mock_opener.return_value = mock_opener_instance
        
        custom_headers = {'Authorization': 'Bearer token123', 'X-Custom': 'value'}
        result = self.http_helper.make_request(
            'http://example.com', 
            headers=custom_headers
        )
        
        # Verify headers were included in request
        call_args = mock_request_class.call_args
        headers_dict = call_args[1]['headers']
        self.assertIn('Authorization', headers_dict)
        self.assertIn('X-Custom', headers_dict)
        self.assertEqual(headers_dict['Authorization'], 'Bearer token123')
    
    @patch('urllib.request.build_opener')
    def test_make_request_http_error(self, mock_opener):
        """Test request with HTTP error response."""
        mock_error = urllib.error.HTTPError(
            url='http://example.com',
            code=404,
            msg='Not Found',
            hdrs={'Content-Type': 'text/html'},
            fp=None
        )
        mock_error.read = Mock(return_value=b'404 - Page Not Found')
        mock_error.headers = {'Content-Type': 'text/html'}
        
        mock_opener_instance = Mock()
        mock_opener_instance.open.side_effect = mock_error
        mock_opener.return_value = mock_opener_instance
        
        result = self.http_helper.make_request('http://example.com/missing')
        
        self.assertEqual(result['status_code'], 404)
        self.assertEqual(result['content'], '404 - Page Not Found')
        self.assertIn('HTTP Error 404', result['error'])
    
    @patch('urllib.request.build_opener')
    def test_make_request_url_error(self, mock_opener):
        """Test request with URL error (network issue)."""
        mock_error = urllib.error.URLError('Network unreachable')
        
        mock_opener_instance = Mock()
        mock_opener_instance.open.side_effect = mock_error
        mock_opener.return_value = mock_opener_instance
        
        result = self.http_helper.make_request('http://unreachable.com')
        
        self.assertIsNone(result['status_code'])
        self.assertIn('URL Error', result['error'])
        self.assertIn('Network unreachable', result['error'])
    
    @patch('urllib.request.build_opener')
    def test_make_request_timeout(self, mock_opener):
        """Test request timeout handling."""
        mock_opener_instance = Mock()
        mock_opener_instance.open.side_effect = socket.timeout()
        mock_opener.return_value = mock_opener_instance
        
        result = self.http_helper.make_request('http://slow.example.com')
        
        self.assertIsNone(result['status_code'])
        self.assertIn('timeout', result['error'])
    
    def test_extract_cookies(self):
        """Test cookie extraction from Set-Cookie header."""
        cookie_header = "session=abc123; HttpOnly, user=john; Path=/"
        self.http_helper._extract_cookies(cookie_header)
        
        self.assertEqual(self.http_helper.session_cookies['session'], 'abc123')
        self.assertEqual(self.http_helper.session_cookies['user'], 'john')
    
    def test_extract_cookies_malformed(self):
        """Test cookie extraction with malformed header."""
        malformed_header = "invalid-cookie-format"
        
        # Should not raise exception
        self.http_helper._extract_cookies(malformed_header)
        
        # Cookies should remain empty
        self.assertEqual(self.http_helper.session_cookies, {})
    
    @patch('urllib.request.build_opener')
    @patch('urllib.request.Request')
    def test_make_request_with_cookies(self, mock_request_class, mock_opener):
        """Test request with existing cookies."""
        # Set some cookies
        self.http_helper.session_cookies = {'session': 'abc123', 'user': 'john'}
        
        mock_response = Mock()
        mock_response.getcode.return_value = 200
        mock_response.headers = {}
        mock_response.read.return_value = b"response"
        
        mock_opener_instance = Mock()
        mock_opener_instance.open.return_value = mock_response
        mock_opener.return_value = mock_opener_instance
        
        result = self.http_helper.make_request('http://example.com')
        
        # Verify Cookie header was added
        call_args = mock_request_class.call_args
        headers_dict = call_args[1]['headers']
        self.assertIn('Cookie', headers_dict)
        cookie_header = headers_dict['Cookie']
        self.assertIn('session=abc123', cookie_header)
        self.assertIn('user=john', cookie_header)


class TestPayloadEncoder(unittest.TestCase):
    """Test cases for PayloadEncoder class."""
    
    def test_url_encode(self):
        """Test URL encoding."""
        payload = "<script>alert('test')</script>"
        encoded = PayloadEncoder.url_encode(payload)
        
        expected = urllib.parse.quote(payload, safe='')
        self.assertEqual(encoded, expected)
        self.assertIn('%3C', encoded)  # <
        self.assertIn('%3E', encoded)  # >
        self.assertIn('%27', encoded)  # '
    
    def test_url_encode_double(self):
        """Test double URL encoding."""
        payload = "<script>"
        encoded = PayloadEncoder.url_encode(payload, double_encode=True)
        
        # Should be encoded twice
        single_encoded = urllib.parse.quote(payload, safe='')
        expected = urllib.parse.quote(single_encoded, safe='')
        self.assertEqual(encoded, expected)
        self.assertIn('%253C', encoded)  # %3C encoded again
    
    def test_html_encode(self):
        """Test HTML entity encoding."""
        payload = "<script>alert('test')&\"other\"</script>"
        encoded = PayloadEncoder.html_encode(payload)
        
        self.assertIn('&lt;', encoded)    # <
        self.assertIn('&gt;', encoded)    # >
        self.assertIn('&amp;', encoded)   # &
        self.assertIn('&quot;', encoded)  # "
        self.assertIn('&#x27;', encoded)  # '
        
        # Should not contain original characters
        self.assertNotIn('<', encoded)
        self.assertNotIn('>', encoded)
        self.assertNotIn('&', encoded.replace('&lt;', '').replace('&gt;', '').replace('&amp;', '').replace('&quot;', '').replace('&#x27;', ''))
    
    def test_base64_encode(self):
        """Test Base64 encoding."""
        payload = "<script>alert('test')</script>"
        encoded = PayloadEncoder.base64_encode(payload)
        
        expected = base64.b64encode(payload.encode('utf-8')).decode('utf-8')
        self.assertEqual(encoded, expected)
        
        # Verify it decodes back to original
        decoded = base64.b64decode(encoded).decode('utf-8')
        self.assertEqual(decoded, payload)
    
    def test_hex_encode(self):
        """Test hex encoding."""
        payload = "alert"
        encoded = PayloadEncoder.hex_encode(payload)
        
        expected = payload.encode('utf-8').hex()
        self.assertEqual(encoded, expected)
        
        # Should only contain hex characters
        self.assertTrue(all(c in '0123456789abcdef' for c in encoded))
    
    def test_unicode_encode(self):
        """Test Unicode escape encoding."""
        payload = "alert"
        encoded = PayloadEncoder.unicode_encode(payload)
        
        # Should contain unicode escapes
        self.assertIn('\\u', encoded)
        # Each character should be escaped
        self.assertEqual(encoded.count('\\u'), len(payload))
        
        # Verify specific encodings
        expected = '\\u0061\\u006c\\u0065\\u0072\\u0074'  # alert in unicode
        self.assertEqual(encoded, expected)
    
    def test_mixed_case(self):
        """Test mixed case encoding."""
        payload = "script"
        encoded = PayloadEncoder.mixed_case(payload)
        
        # Should alternate case
        expected = "ScRiPt"
        self.assertEqual(encoded, expected)
        
        # Different test case
        payload2 = "alert"
        encoded2 = PayloadEncoder.mixed_case(payload2)
        expected2 = "AlErT"
        self.assertEqual(encoded2, expected2)
    
    def test_encoding_with_special_characters(self):
        """Test encoding with special characters."""
        payload = "test\n\t\r"
        
        # URL encoding should handle special chars
        url_encoded = PayloadEncoder.url_encode(payload)
        self.assertIn('%0A', url_encoded)  # \n
        self.assertIn('%09', url_encoded)  # \t
        self.assertIn('%0D', url_encoded)  # \r
        
        # Base64 should handle special chars
        b64_encoded = PayloadEncoder.base64_encode(payload)
        decoded = base64.b64decode(b64_encoded).decode('utf-8')
        self.assertEqual(decoded, payload)
    
    def test_encoding_empty_string(self):
        """Test encoding empty strings."""
        empty = ""
        
        self.assertEqual(PayloadEncoder.url_encode(empty), "")
        self.assertEqual(PayloadEncoder.html_encode(empty), "")
        self.assertEqual(PayloadEncoder.base64_encode(empty), "")
        self.assertEqual(PayloadEncoder.hex_encode(empty), "")
        self.assertEqual(PayloadEncoder.unicode_encode(empty), "")
        self.assertEqual(PayloadEncoder.mixed_case(empty), "")


class TestSecurityUtils(unittest.TestCase):
    """Test cases for SecurityUtils class."""
    
    def test_generate_secure_token_default_length(self):
        """Test secure token generation with default length."""
        token = SecurityUtils.generate_secure_token()
        
        self.assertIsInstance(token, str)
        self.assertEqual(len(token), 64)  # 32 bytes = 64 hex chars
        
        # Should only contain hex characters
        self.assertTrue(all(c in '0123456789abcdef' for c in token))
    
    def test_generate_secure_token_custom_length(self):
        """Test secure token generation with custom length."""
        token = SecurityUtils.generate_secure_token(16)
        
        self.assertIsInstance(token, str)
        self.assertEqual(len(token), 32)  # 16 bytes = 32 hex chars
    
    def test_generate_secure_token_uniqueness(self):
        """Test that generated tokens are unique."""
        tokens = [SecurityUtils.generate_secure_token() for _ in range(10)]
        
        # All tokens should be unique
        self.assertEqual(len(set(tokens)), 10)
    
    def test_hash_string_sha256(self):
        """Test SHA256 string hashing."""
        text = "test string"
        hash_result = SecurityUtils.hash_string(text, 'sha256')
        
        expected = hashlib.sha256(text.encode('utf-8')).hexdigest()
        self.assertEqual(hash_result, expected)
        self.assertEqual(len(hash_result), 64)  # SHA256 produces 64 hex chars
    
    def test_hash_string_md5(self):
        """Test MD5 string hashing."""
        text = "test string"
        hash_result = SecurityUtils.hash_string(text, 'md5')
        
        expected = hashlib.md5(text.encode('utf-8')).hexdigest()
        self.assertEqual(hash_result, expected)
        self.assertEqual(len(hash_result), 32)  # MD5 produces 32 hex chars
    
    def test_hash_string_sha1(self):
        """Test SHA1 string hashing."""
        text = "test string"
        hash_result = SecurityUtils.hash_string(text, 'sha1')
        
        expected = hashlib.sha1(text.encode('utf-8')).hexdigest()
        self.assertEqual(hash_result, expected)
        self.assertEqual(len(hash_result), 40)  # SHA1 produces 40 hex chars
    
    def test_hash_string_sha512(self):
        """Test SHA512 string hashing."""
        text = "test string"
        hash_result = SecurityUtils.hash_string(text, 'sha512')
        
        expected = hashlib.sha512(text.encode('utf-8')).hexdigest()
        self.assertEqual(hash_result, expected)
        self.assertEqual(len(hash_result), 128)  # SHA512 produces 128 hex chars
    
    def test_hash_string_invalid_algorithm(self):
        """Test hashing with invalid algorithm."""
        with self.assertRaises(ValueError) as context:
            SecurityUtils.hash_string("test", 'invalid_algorithm')
        
        self.assertIn("Unsupported algorithm", str(context.exception))
    
    def test_create_hmac_sha256(self):
        """Test HMAC creation with SHA256."""
        message = "test message"
        key = "secret_key"
        
        hmac_result = SecurityUtils.create_hmac(message, key, 'sha256')
        
        expected = hmac.new(
            key.encode('utf-8'), 
            message.encode('utf-8'), 
            hashlib.sha256
        ).hexdigest()
        self.assertEqual(hmac_result, expected)
    
    def test_create_hmac_sha1(self):
        """Test HMAC creation with SHA1."""
        message = "test message"
        key = "secret_key"
        
        hmac_result = SecurityUtils.create_hmac(message, key, 'sha1')
        
        expected = hmac.new(
            key.encode('utf-8'), 
            message.encode('utf-8'), 
            hashlib.sha1
        ).hexdigest()
        self.assertEqual(hmac_result, expected)
    
    def test_create_hmac_md5(self):
        """Test HMAC creation with MD5."""
        message = "test message"
        key = "secret_key"
        
        hmac_result = SecurityUtils.create_hmac(message, key, 'md5')
        
        expected = hmac.new(
            key.encode('utf-8'), 
            message.encode('utf-8'), 
            hashlib.md5
        ).hexdigest()
        self.assertEqual(hmac_result, expected)
    
    def test_create_hmac_invalid_algorithm(self):
        """Test HMAC creation with invalid algorithm."""
        with self.assertRaises(ValueError) as context:
            SecurityUtils.create_hmac("message", "key", 'invalid')
        
        self.assertIn("Unsupported algorithm", str(context.exception))
    
    @patch('builtins.open', new_callable=mock_open)
    @patch('pathlib.Path.mkdir')
    @patch('pathlib.Path.chmod')
    def test_safe_file_write_success(self, mock_chmod, mock_mkdir, mock_file):
        """Test successful safe file writing."""
        filepath = "/test/path/file.txt"
        content = "test content"
        
        result = SecurityUtils.safe_file_write(filepath, content)
        
        self.assertTrue(result)
        mock_mkdir.assert_called_once_with(parents=True, exist_ok=True)
        mock_file.assert_called_once_with(filepath, 'w', encoding='utf-8')
        mock_file().write.assert_called_once_with(content)
        mock_chmod.assert_called_once_with(0o600)
    
    def test_safe_file_write_content_too_large(self):
        """Test safe file write with content too large."""
        filepath = "/test/file.txt"
        large_content = "a" * 20000000  # > 10MB default limit
        
        result = SecurityUtils.safe_file_write(filepath, large_content)
        
        self.assertFalse(result)
    
    @patch('builtins.open', new_callable=mock_open)
    @patch('pathlib.Path.mkdir')
    def test_safe_file_write_custom_size_limit(self, mock_mkdir, mock_file):
        """Test safe file write with custom size limit."""
        filepath = "/test/file.txt"
        content = "a" * 1000
        
        result = SecurityUtils.safe_file_write(filepath, content, max_size=500)
        
        self.assertFalse(result)  # Content exceeds custom limit
    
    @patch('builtins.open', side_effect=PermissionError("Access denied"))
    @patch('pathlib.Path.mkdir')
    def test_safe_file_write_permission_error(self, mock_mkdir, mock_file):
        """Test safe file write with permission error."""
        filepath = "/test/file.txt"
        content = "test content"
        
        result = SecurityUtils.safe_file_write(filepath, content)
        
        self.assertFalse(result)


class TestTimeUtils(unittest.TestCase):
    """Test cases for TimeUtils class."""
    
    @patch('time.sleep')
    @patch('secrets.randbelow', return_value=50)  # Returns middle value
    def test_sleep_with_jitter(self, mock_randbelow, mock_sleep):
        """Test sleep with jitter functionality."""
        base_delay = 2.0
        jitter_percent = 0.2
        
        TimeUtils.sleep_with_jitter(base_delay, jitter_percent)
        
        # Should have called sleep with jittered delay
        mock_sleep.assert_called_once()
        actual_delay = mock_sleep.call_args[0][0]
        
        # Delay should be within jitter range
        min_delay = base_delay - (base_delay * jitter_percent)
        max_delay = base_delay + (base_delay * jitter_percent)
        self.assertGreaterEqual(actual_delay, min_delay)
        self.assertLessEqual(actual_delay, max_delay)
    
    @patch('secrets.randbelow', return_value=0)  # Minimum jitter
    @patch('time.sleep')
    def test_sleep_with_jitter_minimum(self, mock_sleep, mock_randbelow):
        """Test sleep with minimum jitter."""
        TimeUtils.sleep_with_jitter(1.0, 0.1)
        
        # Should sleep for at least the base delay minus jitter
        actual_delay = mock_sleep.call_args[0][0]
        self.assertGreaterEqual(actual_delay, 0)
    
    @patch('time.time')
    def test_measure_response_time(self, mock_time):
        """Test response time measurement."""
        # Mock time.time() to return specific values
        mock_time.side_effect = [1000.0, 1002.5]  # 2.5 second difference
        
        def test_function(x, y):
            return x + y
        
        result, execution_time = TimeUtils.measure_response_time(test_function, 3, 4)
        
        self.assertEqual(result, 7)  # 3 + 4
        self.assertEqual(execution_time, 2.5)
    
    def test_measure_response_time_with_exception(self):
        """Test response time measurement when function raises exception."""
        def failing_function():
            raise ValueError("Test error")
        
        with self.assertRaises(ValueError):
            TimeUtils.measure_response_time(failing_function)
    
    def test_is_response_delayed_true(self):
        """Test delayed response detection - should return True."""
        response_time = 5.0
        baseline = 1.0
        threshold = 2.0
        
        result = TimeUtils.is_response_delayed(response_time, baseline, threshold)
        
        self.assertTrue(result)  # 5.0 >= (1.0 * 2.0)
    
    def test_is_response_delayed_false(self):
        """Test delayed response detection - should return False."""
        response_time = 1.5
        baseline = 1.0
        threshold = 2.0
        
        result = TimeUtils.is_response_delayed(response_time, baseline, threshold)
        
        self.assertFalse(result)  # 1.5 < (1.0 * 2.0)
    
    def test_is_response_delayed_edge_case(self):
        """Test delayed response detection at threshold boundary."""
        response_time = 2.0
        baseline = 1.0
        threshold = 2.0
        
        result = TimeUtils.is_response_delayed(response_time, baseline, threshold)
        
        self.assertTrue(result)  # 2.0 >= (1.0 * 2.0)
    
    def test_is_response_delayed_custom_threshold(self):
        """Test delayed response detection with custom threshold."""
        response_time = 3.0
        baseline = 1.0
        threshold = 5.0
        
        result = TimeUtils.is_response_delayed(response_time, baseline, threshold)
        
        self.assertFalse(result)  # 3.0 < (1.0 * 5.0)


class TestGetHttpHelperFunction(unittest.TestCase):
    """Test cases for get_http_helper convenience function."""
    
    def test_get_http_helper_defaults(self):
        """Test get_http_helper with default parameters."""
        helper = get_http_helper()
        
        self.assertIsInstance(helper, HttpHelper)
        self.assertEqual(helper.timeout, 30)
        self.assertEqual(helper.user_agent, 'SecureLab-M3/1.0 (Security Research)')
        self.assertFalse(helper.verify_ssl)
    
    def test_get_http_helper_custom_params(self):
        """Test get_http_helper with custom parameters."""
        helper = get_http_helper(
            timeout=60, 
            user_agent="Custom Test Agent", 
            verify_ssl=True
        )
        
        self.assertIsInstance(helper, HttpHelper)
        self.assertEqual(helper.timeout, 60)
        self.assertEqual(helper.user_agent, "Custom Test Agent")
        self.assertTrue(helper.verify_ssl)


class TestUtilsIntegration(unittest.TestCase):
    """Integration tests for utility functions working together."""
    
    def test_input_validation_and_http_request_flow(self):
        """Test complete flow from input validation to HTTP request."""
        # Test URL validation
        test_url = "https://example.com/api/test"
        self.assertTrue(InputValidator.is_valid_url(test_url))
        
        # Test payload validation
        test_payload = "<script>alert('test')</script>"
        self.assertTrue(InputValidator.validate_payload(test_payload))
        
        # Test payload encoding
        encoded_payload = PayloadEncoder.url_encode(test_payload)
        self.assertIn('%3C', encoded_payload)
        
        # Create HTTP helper (would normally make request)
        helper = get_http_helper(timeout=15)
        self.assertIsInstance(helper, HttpHelper)
    
    def test_security_utils_token_and_hash_flow(self):
        """Test security token generation and hashing flow."""
        # Generate secure token
        token = SecurityUtils.generate_secure_token(16)
        self.assertEqual(len(token), 32)  # 16 bytes = 32 hex chars
        
        # Hash the token
        token_hash = SecurityUtils.hash_string(token, 'sha256')
        self.assertEqual(len(token_hash), 64)  # SHA256 = 64 hex chars
        
        # Create HMAC with token
        message = "test message"
        hmac_result = SecurityUtils.create_hmac(message, token, 'sha256')
        self.assertIsInstance(hmac_result, str)
        self.assertEqual(len(hmac_result), 64)
    
    def test_payload_encoding_combinations(self):
        """Test various payload encoding combinations."""
        original_payload = "<script>alert('XSS')</script>"
        
        # Test multiple encoding layers
        url_encoded = PayloadEncoder.url_encode(original_payload)
        double_url_encoded = PayloadEncoder.url_encode(url_encoded, double_encode=True)
        
        # Test base64 then URL encode
        b64_encoded = PayloadEncoder.base64_encode(original_payload)
        b64_url_encoded = PayloadEncoder.url_encode(b64_encoded)
        
        # Test HTML then URL encode
        html_encoded = PayloadEncoder.html_encode(original_payload)
        html_url_encoded = PayloadEncoder.url_encode(html_encoded)
        
        # All should be different
        encodings = [
            original_payload, url_encoded, double_url_encoded, 
            b64_encoded, b64_url_encoded, html_encoded, html_url_encoded
        ]
        
        unique_encodings = set(encodings)
        self.assertEqual(len(unique_encodings), len(encodings))
    
    @patch('time.time')
    def test_time_utils_with_http_simulation(self, mock_time):
        """Test time utilities with simulated HTTP operations."""
        # Simulate timing HTTP requests
        mock_time.side_effect = [1000.0, 1001.5, 1002.0, 1007.0]
        
        def simulated_request():
            return "response data"
        
        # Measure first request (fast)
        result1, time1 = TimeUtils.measure_response_time(simulated_request)
        self.assertEqual(time1, 1.5)
        
        # Measure second request (slow)
        result2, time2 = TimeUtils.measure_response_time(simulated_request)
        self.assertEqual(time2, 5.0)
        
        # Check if second request is delayed compared to first
        is_delayed = TimeUtils.is_response_delayed(time2, time1, 2.0)
        self.assertTrue(is_delayed)  # 5.0 >= (1.5 * 2.0)


if __name__ == '__main__':
    # Run the tests
    unittest.main(verbosity=2)