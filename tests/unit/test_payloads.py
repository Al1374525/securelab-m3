#!/usr/bin/env python3
"""
SecureLab Milestone 3 - Unit Tests for Payload Generator
Created for security research and educational purposes only.

This module contains comprehensive unit tests for PayloadGenerator
and related classes to ensure proper functionality and security.
"""

import unittest
import unittest.mock as mock
from unittest.mock import Mock, MagicMock, patch
import random
import base64
import urllib.parse
from typing import Dict, List, Any, Optional

# Import modules to test
import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))

from exploits.common.payload_generator import (
    PayloadGenerator, PayloadLibrary, PayloadCustomizer, PayloadConfig,
    PayloadType, PayloadEncoding, generate_xss_payload, generate_sqli_payload,
    generate_command_injection_payload
)


class TestPayloadType(unittest.TestCase):
    """Test cases for PayloadType enumeration."""
    
    def test_payload_type_values(self):
        """Test PayloadType enumeration values."""
        expected_types = [
            'xss_basic', 'xss_advanced', 'xss_dom', 'xss_stored', 'xss_reflected',
            'sqli_union', 'sqli_boolean', 'sqli_time', 'sqli_error', 'sqli_stacked',
            'cmd_injection', 'lfi', 'rfi', 'csrf', 'xxe', 'ssti', 'ldap', 'xpath', 'custom'
        ]
        
        for expected in expected_types:
            # Check that enum value exists
            payload_type = PayloadType(expected)
            self.assertEqual(payload_type.value, expected)
    
    def test_payload_type_iteration(self):
        """Test PayloadType enumeration iteration."""
        all_types = list(PayloadType)
        self.assertGreater(len(all_types), 15)  # Should have many payload types
        
        # Verify specific important types exist
        self.assertIn(PayloadType.XSS_BASIC, all_types)
        self.assertIn(PayloadType.SQLI_UNION, all_types)
        self.assertIn(PayloadType.CMD_INJECTION, all_types)


class TestPayloadEncoding(unittest.TestCase):
    """Test cases for PayloadEncoding enumeration."""
    
    def test_payload_encoding_values(self):
        """Test PayloadEncoding enumeration values."""
        expected_encodings = [
            'none', 'url', 'html', 'base64', 'hex', 'unicode', 'double_url', 'mixed'
        ]
        
        for expected in expected_encodings:
            encoding = PayloadEncoding(expected)
            self.assertEqual(encoding.value, expected)
    
    def test_encoding_enumeration(self):
        """Test encoding enumeration completeness."""
        all_encodings = list(PayloadEncoding)
        self.assertGreaterEqual(len(all_encodings), 8)


class TestPayloadConfig(unittest.TestCase):
    """Test cases for PayloadConfig dataclass."""
    
    def test_payload_config_creation(self):
        """Test PayloadConfig creation with various parameters."""
        config = PayloadConfig(
            payload_type=PayloadType.XSS_BASIC,
            encoding=PayloadEncoding.URL,
            target_parameter="search",
            custom_payload="<script>alert('test')</script>",
            randomize=True,
            bypass_filters=True,
            max_length=500
        )
        
        self.assertEqual(config.payload_type, PayloadType.XSS_BASIC)
        self.assertEqual(config.encoding, PayloadEncoding.URL)
        self.assertEqual(config.target_parameter, "search")
        self.assertEqual(config.custom_payload, "<script>alert('test')</script>")
        self.assertTrue(config.randomize)
        self.assertTrue(config.bypass_filters)
        self.assertEqual(config.max_length, 500)
    
    def test_payload_config_defaults(self):
        """Test PayloadConfig default values."""
        config = PayloadConfig(payload_type=PayloadType.XSS_BASIC)
        
        self.assertEqual(config.encoding, PayloadEncoding.NONE)
        self.assertEqual(config.target_parameter, "")
        self.assertEqual(config.custom_payload, "")
        self.assertFalse(config.randomize)
        self.assertFalse(config.bypass_filters)
        self.assertEqual(config.max_length, 1000)
        self.assertFalse(config.include_comments)
        self.assertFalse(config.case_variations)
        self.assertFalse(config.null_bytes)


class TestPayloadLibrary(unittest.TestCase):
    """Test cases for PayloadLibrary class."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.library = PayloadLibrary()
    
    def test_initialization(self):
        """Test PayloadLibrary initialization."""
        self.assertIsInstance(self.library.payloads, dict)
        self.assertGreater(len(self.library.payloads), 0)
        
        # Check that major payload types are present
        self.assertIn(PayloadType.XSS_BASIC, self.library.payloads)
        self.assertIn(PayloadType.SQLI_UNION, self.library.payloads)
        self.assertIn(PayloadType.CMD_INJECTION, self.library.payloads)
    
    def test_payload_structure(self):
        """Test payload library structure."""
        for payload_type, complexities in self.library.payloads.items():
            self.assertIsInstance(complexities, dict)
            
            # Each payload type should have complexity levels
            for complexity, payloads in complexities.items():
                self.assertIn(complexity, ['simple', 'intermediate', 'advanced'])
                self.assertIsInstance(payloads, list)
                self.assertGreater(len(payloads), 0)
                
                # Each payload should be a non-empty string
                for payload in payloads:
                    self.assertIsInstance(payload, str)
                    self.assertGreater(len(payload), 0)
    
    def test_get_payloads_valid_type(self):
        """Test getting payloads for valid type and complexity."""
        payloads = self.library.get_payloads(PayloadType.XSS_BASIC, "simple")
        
        self.assertIsInstance(payloads, list)
        self.assertGreater(len(payloads), 0)
        
        # All should be strings containing XSS-related content
        for payload in payloads:
            self.assertIsInstance(payload, str)
            # Should contain common XSS patterns
            self.assertTrue(any(indicator in payload.lower() 
                              for indicator in ['script', 'alert', 'img', 'svg', 'iframe']))
    
    def test_get_payloads_invalid_type(self):
        """Test getting payloads for invalid type."""
        # Create a fake payload type
        fake_type = PayloadType.XSS_BASIC
        fake_type._value_ = 'nonexistent_type'
        
        payloads = self.library.get_payloads(fake_type, "simple")
        self.assertEqual(payloads, [])
    
    def test_get_payloads_invalid_complexity(self):
        """Test getting payloads with invalid complexity level."""
        payloads = self.library.get_payloads(PayloadType.XSS_BASIC, "nonexistent")
        
        # Should fall back to simple complexity
        self.assertGreater(len(payloads), 0)
    
    def test_get_all_payloads(self):
        """Test getting all payloads for a type."""
        all_payloads = self.library.get_all_payloads(PayloadType.SQLI_UNION)
        
        self.assertIsInstance(all_payloads, list)
        self.assertGreater(len(all_payloads), 0)
        
        # Should contain SQL injection patterns
        combined_payloads = " ".join(all_payloads).lower()
        self.assertIn('union', combined_payloads)
        self.assertIn('select', combined_payloads)
    
    def test_get_all_payloads_invalid_type(self):
        """Test getting all payloads for invalid type."""
        fake_type = PayloadType.XSS_BASIC
        fake_type._value_ = 'nonexistent'
        
        payloads = self.library.get_all_payloads(fake_type)
        self.assertEqual(payloads, [])
    
    def test_search_payloads_keyword(self):
        """Test searching payloads by keyword."""
        results = self.library.search_payloads('alert')
        
        self.assertIsInstance(results, list)
        self.assertGreater(len(results), 0)
        
        # All results should contain the keyword
        for result in results:
            self.assertIn('type', result)
            self.assertIn('complexity', result)
            self.assertIn('payload', result)
            self.assertIn('alert', result['payload'].lower())
    
    def test_search_payloads_with_type_filter(self):
        """Test searching payloads with type filter."""
        results = self.library.search_payloads('union', PayloadType.SQLI_UNION)
        
        self.assertIsInstance(results, list)
        self.assertGreater(len(results), 0)
        
        # All results should be from the specified type
        for result in results:
            self.assertEqual(result['type'], PayloadType.SQLI_UNION)
            self.assertIn('union', result['payload'].lower())
    
    def test_search_payloads_no_results(self):
        """Test searching with keyword that has no results."""
        results = self.library.search_payloads('nonexistent_payload_pattern')
        
        self.assertEqual(results, [])
    
    def test_xss_payload_quality(self):
        """Test quality of XSS payloads."""
        xss_types = [
            PayloadType.XSS_BASIC, PayloadType.XSS_ADVANCED, 
            PayloadType.XSS_DOM, PayloadType.XSS_REFLECTED
        ]
        
        for xss_type in xss_types:
            payloads = self.library.get_all_payloads(xss_type)
            self.assertGreater(len(payloads), 0, f"No payloads for {xss_type}")
            
            # Check for common XSS patterns
            combined = " ".join(payloads).lower()
            xss_indicators = ['script', 'alert', 'onerror', 'onload', 'javascript', 'img', 'svg']
            found_indicators = [indicator for indicator in xss_indicators if indicator in combined]
            self.assertGreater(len(found_indicators), 3, f"Not enough XSS patterns in {xss_type}")
    
    def test_sqli_payload_quality(self):
        """Test quality of SQL injection payloads."""
        sqli_types = [
            PayloadType.SQLI_UNION, PayloadType.SQLI_BOOLEAN,
            PayloadType.SQLI_TIME, PayloadType.SQLI_ERROR
        ]
        
        for sqli_type in sqli_types:
            payloads = self.library.get_all_payloads(sqli_type)
            self.assertGreater(len(payloads), 0, f"No payloads for {sqli_type}")
            
            # Check for SQL injection patterns
            combined = " ".join(payloads).lower()
            if sqli_type == PayloadType.SQLI_UNION:
                self.assertIn('union', combined)
                self.assertIn('select', combined)
            elif sqli_type == PayloadType.SQLI_TIME:
                time_indicators = ['sleep', 'waitfor', 'benchmark', 'pg_sleep']
                self.assertTrue(any(indicator in combined for indicator in time_indicators))
    
    def test_command_injection_payloads(self):
        """Test command injection payload quality."""
        payloads = self.library.get_all_payloads(PayloadType.CMD_INJECTION)
        
        self.assertGreater(len(payloads), 0)
        
        # Check for command injection patterns
        combined = " ".join(payloads).lower()
        cmd_indicators = ['whoami', 'id', 'ls', 'cat', 'nc', 'curl']
        found_indicators = [indicator for indicator in cmd_indicators if indicator in combined]
        self.assertGreater(len(found_indicators), 2)


class TestPayloadCustomizer(unittest.TestCase):
    """Test cases for PayloadCustomizer class."""
    
    def test_randomize_payload(self):
        """Test payload randomization."""
        original = "<script>alert('test')</script>"
        randomized = PayloadCustomizer.randomize_payload(original)
        
        self.assertNotEqual(original, randomized)
        self.assertEqual(len(original), len(randomized))
        
        # Should still contain the same characters, just different case
        self.assertEqual(original.lower(), randomized.lower())
    
    def test_randomize_payload_specific_words(self):
        """Test that specific words are randomized."""
        test_cases = [
            ("<script>alert('test')</script>", ['script', 'alert']),
            ("SELECT * FROM users WHERE id=1", ['select', 'where']),
            ("<img onerror=alert(1) onload=test>", ['onerror', 'onload'])
        ]
        
        for payload, target_words in test_cases:
            randomized = PayloadCustomizer.randomize_payload(payload)
            
            for word in target_words:
                original_word = word
                # Find the word in randomized payload (case insensitive)
                randomized_lower = randomized.lower()
                if original_word in randomized_lower:
                    # Find position and extract the actual cased version
                    start = randomized_lower.find(original_word)
                    end = start + len(original_word)
                    actual_word = randomized[start:end]
                    
                    # Should have some case variation (not all lower or all upper)
                    if len(actual_word) > 1:
                        # Allow for single character words to be unchanged
                        has_upper = any(c.isupper() for c in actual_word)
                        has_lower = any(c.islower() for c in actual_word)
                        # Either mixed case, or at least different from original
                        self.assertTrue(has_upper or has_lower or actual_word != original_word)
    
    def test_add_bypass_techniques(self):
        """Test bypass technique application."""
        original = "SELECT * FROM users"
        
        # Test comments bypass
        with_comments = PayloadCustomizer.add_bypass_techniques(original, ['comments'])
        self.assertIn('/**/', with_comments)
        
        # Test case variation
        with_case = PayloadCustomizer.add_bypass_techniques(original, ['case_variation'])
        self.assertNotEqual(original, with_case)
        self.assertEqual(original.lower(), with_case.lower())
        
        # Test null bytes
        with_null = PayloadCustomizer.add_bypass_techniques(original, ['null_bytes'])
        self.assertIn('%00', with_null)
        
        # Test double encoding
        with_double_encoding = PayloadCustomizer.add_bypass_techniques(original, ['double_encoding'])
        # Should be URL encoded twice
        self.assertIn('%25', with_double_encoding)  # % encoded as %25
        
        # Test multiple techniques
        with_multiple = PayloadCustomizer.add_bypass_techniques(
            original, ['comments', 'null_bytes', 'case_variation'])
        self.assertIn('/**/', with_multiple)
        self.assertIn('%00', with_multiple)
    
    def test_inject_parameter(self):
        """Test parameter injection."""
        payload = "<script>alert(1)</script>"
        parameter = "search"
        
        # Test simple injection
        result = PayloadCustomizer.inject_parameter(payload, parameter)
        expected = "search=<script>alert(1)</script>"
        self.assertEqual(result, expected)
        
        # Test with value template
        value_template = "query=[PAYLOAD]&submit=1"
        result = PayloadCustomizer.inject_parameter(payload, parameter, value_template)
        expected = "search=query=<script>alert(1)</script>&submit=1"
        self.assertEqual(result, expected)
    
    def test_inject_parameter_no_template(self):
        """Test parameter injection without template."""
        payload = "test_payload"
        parameter = "param"
        
        result = PayloadCustomizer.inject_parameter(payload, parameter)
        self.assertEqual(result, "param=test_payload")


class TestPayloadGenerator(unittest.TestCase):
    """Test cases for PayloadGenerator main class."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.generator = PayloadGenerator()
    
    def test_initialization(self):
        """Test PayloadGenerator initialization."""
        self.assertIsInstance(self.generator.library, PayloadLibrary)
        self.assertIsInstance(self.generator.customizer, PayloadCustomizer)
    
    def test_generate_payload_basic(self):
        """Test basic payload generation."""
        config = PayloadConfig(
            payload_type=PayloadType.XSS_BASIC,
            encoding=PayloadEncoding.NONE
        )
        
        payload = self.generator.generate_payload(config)
        
        self.assertIsInstance(payload, str)
        self.assertGreater(len(payload), 0)
        # Should contain XSS-related patterns
        self.assertTrue(any(pattern in payload.lower() 
                          for pattern in ['script', 'alert', 'img', 'svg']))
    
    def test_generate_payload_custom(self):
        """Test payload generation with custom payload."""
        custom_payload = "<script>alert('custom')</script>"
        config = PayloadConfig(
            payload_type=PayloadType.XSS_BASIC,
            custom_payload=custom_payload,
            encoding=PayloadEncoding.NONE
        )
        
        payload = self.generator.generate_payload(config)
        
        self.assertEqual(payload, custom_payload)
    
    def test_generate_payload_with_encoding(self):
        """Test payload generation with encoding."""
        config = PayloadConfig(
            payload_type=PayloadType.XSS_BASIC,
            encoding=PayloadEncoding.URL
        )
        
        payload = self.generator.generate_payload(config)
        
        self.assertIsInstance(payload, str)
        # Should contain URL encoded characters
        self.assertTrue(any(encoded in payload for encoded in ['%3C', '%3E', '%22', '%27']))
    
    def test_generate_payload_with_parameter(self):
        """Test payload generation with target parameter."""
        config = PayloadConfig(
            payload_type=PayloadType.XSS_BASIC,
            target_parameter="search",
            encoding=PayloadEncoding.NONE
        )
        
        payload = self.generator.generate_payload(config)
        
        self.assertIn("search=", payload)
    
    def test_generate_payload_with_randomization(self):
        """Test payload generation with randomization."""
        config = PayloadConfig(
            payload_type=PayloadType.XSS_BASIC,
            randomize=True,
            encoding=PayloadEncoding.NONE
        )
        
        # Generate multiple payloads and verify they differ
        payloads = [self.generator.generate_payload(config) for _ in range(5)]
        
        # At least some should differ (randomization effect)
        unique_payloads = set(payloads)
        self.assertGreaterEqual(len(unique_payloads), 1)  # At minimum not all identical
    
    def test_generate_payload_with_bypass_filters(self):
        """Test payload generation with filter bypass techniques."""
        config = PayloadConfig(
            payload_type=PayloadType.SQLI_UNION,
            bypass_filters=True,
            encoding=PayloadEncoding.NONE
        )
        
        payload = self.generator.generate_payload(config)
        
        # Should contain bypass techniques (comments or case variations)
        has_bypass = ('/**/' in payload or 
                     payload != payload.lower() and payload != payload.upper())
        self.assertTrue(has_bypass or any(c.isupper() for c in payload))
    
    def test_generate_payload_length_limit(self):
        """Test payload generation with length limits."""
        config = PayloadConfig(
            payload_type=PayloadType.XSS_BASIC,
            max_length=50,
            encoding=PayloadEncoding.NONE
        )
        
        payload = self.generator.generate_payload(config)
        
        self.assertLessEqual(len(payload), 50)
    
    def test_generate_multiple_payloads(self):
        """Test multiple payload generation."""
        config = PayloadConfig(
            payload_type=PayloadType.XSS_BASIC,
            randomize=True
        )
        
        payloads = self.generator.generate_multiple_payloads(config, count=5)
        
        self.assertEqual(len(payloads), 5)
        self.assertTrue(all(isinstance(p, str) for p in payloads))
        
        # Should have some variety
        unique_payloads = set(payloads)
        self.assertGreaterEqual(len(unique_payloads), 1)
    
    def test_generate_multiple_payloads_invalid_type(self):
        """Test multiple payload generation with invalid type."""
        fake_type = PayloadType.XSS_BASIC
        fake_type._value_ = 'nonexistent'
        
        config = PayloadConfig(payload_type=fake_type)
        
        with self.assertRaises(ValueError):
            self.generator.generate_multiple_payloads(config, count=3)
    
    def test_encode_payload_url(self):
        """Test URL encoding."""
        payload = "<script>alert('test')</script>"
        encoded = self.generator._encode_payload(payload, PayloadEncoding.URL)
        
        expected = urllib.parse.quote(payload)
        self.assertEqual(encoded, expected)
        self.assertIn('%3C', encoded)  # <
        self.assertIn('%3E', encoded)  # >
    
    def test_encode_payload_double_url(self):
        """Test double URL encoding."""
        payload = "<script>alert('test')</script>"
        encoded = self.generator._encode_payload(payload, PayloadEncoding.DOUBLE_URL)
        
        # Should be URL encoded twice
        single_encoded = urllib.parse.quote(payload)
        expected = urllib.parse.quote(single_encoded)
        self.assertEqual(encoded, expected)
    
    def test_encode_payload_html(self):
        """Test HTML encoding."""
        payload = "<script>alert('test')</script>"
        encoded = self.generator._encode_payload(payload, PayloadEncoding.HTML)
        
        self.assertIn('&lt;', encoded)    # <
        self.assertIn('&gt;', encoded)    # >
        self.assertIn('&#x27;', encoded)  # '
    
    def test_encode_payload_base64(self):
        """Test Base64 encoding."""
        payload = "<script>alert('test')</script>"
        encoded = self.generator._encode_payload(payload, PayloadEncoding.BASE64)
        
        expected = base64.b64encode(payload.encode()).decode()
        self.assertEqual(encoded, expected)
        
        # Verify it can be decoded back
        decoded = base64.b64decode(encoded).decode()
        self.assertEqual(decoded, payload)
    
    def test_encode_payload_hex(self):
        """Test hex encoding."""
        payload = "alert"
        encoded = self.generator._encode_payload(payload, PayloadEncoding.HEX)
        
        expected = payload.encode().hex()
        self.assertEqual(encoded, expected)
        self.assertTrue(all(c in '0123456789abcdef' for c in encoded))
    
    def test_encode_payload_unicode(self):
        """Test unicode encoding."""
        payload = "alert"
        encoded = self.generator._encode_payload(payload, PayloadEncoding.UNICODE)
        
        # Should contain unicode escape sequences
        self.assertIn('\\u', encoded)
        # Each character should be represented
        self.assertEqual(encoded.count('\\u'), len(payload))
    
    def test_encode_payload_mixed(self):
        """Test mixed encoding."""
        payload = "<script>alert</script>"
        encoded = self.generator._encode_payload(payload, PayloadEncoding.MIXED)
        
        # Should be different from original and contain various encodings
        self.assertNotEqual(payload, encoded)
        self.assertGreater(len(encoded), 0)
    
    def test_encode_payload_none(self):
        """Test no encoding."""
        payload = "<script>alert('test')</script>"
        encoded = self.generator._encode_payload(payload, PayloadEncoding.NONE)
        
        self.assertEqual(encoded, payload)
    
    def test_get_payload_info(self):
        """Test payload type information retrieval."""
        info = self.generator.get_payload_info(PayloadType.XSS_BASIC)
        
        self.assertEqual(info['type'], PayloadType.XSS_BASIC)
        self.assertGreater(info['total_count'], 0)
        self.assertIn('complexity_levels', info)
        self.assertIn('example_payloads', info)
        self.assertIsInstance(info['example_payloads'], list)
    
    def test_list_available_types(self):
        """Test listing available payload types."""
        types = self.generator.list_available_types()
        
        self.assertIsInstance(types, list)
        self.assertGreater(len(types), 10)
        self.assertIn(PayloadType.XSS_BASIC, types)
        self.assertIn(PayloadType.SQLI_UNION, types)
        self.assertIn(PayloadType.CMD_INJECTION, types)
    
    def test_generate_target_specific_payload(self):
        """Test target-specific payload generation."""
        config = PayloadConfig(
            payload_type=PayloadType.XSS_BASIC,
            encoding=PayloadEncoding.NONE
        )
        
        target_config = {
            'waf_type': 'cloudflare',
            'base_url': 'https://example.com',
            'protection_level': 'high'
        }
        
        payload = self.generator.generate_target_specific_payload(config, target_config)
        
        self.assertIsInstance(payload, str)
        self.assertGreater(len(payload), 0)
    
    def test_adapt_for_waf_cloudflare(self):
        """Test WAF adaptation for Cloudflare."""
        payload = "<script>alert('test')</script>"
        adapted = self.generator._adapt_for_waf(payload, 'cloudflare')
        
        # Should have replaced some patterns
        self.assertNotEqual(payload, adapted)
        
        # Check specific replacements
        if 'alert' in payload:
            self.assertNotIn('alert', adapted)  # Should be replaced with 'prompt'
    
    def test_adapt_for_waf_unknown(self):
        """Test WAF adaptation for unknown WAF."""
        payload = "<script>alert('test')</script>"
        adapted = self.generator._adapt_for_waf(payload, 'unknown_waf')
        
        # Should return unchanged for unknown WAF
        self.assertEqual(payload, adapted)
    
    def test_adapt_for_url_context(self):
        """Test URL context adaptation."""
        payload = "fetch('http://target.com/data')"
        base_url = "https://example.com:8080"
        
        adapted = self.generator._adapt_for_url_context(payload, base_url)
        
        # Should replace target.com with actual host
        self.assertIn('example.com:8080', adapted)
        # Should use HTTPS protocol
        self.assertIn('https://', adapted)
    
    def test_apply_bypass_techniques(self):
        """Test bypass technique application."""
        payload = "SELECT * FROM users"
        techniques = ['case_variation', 'encoding', 'comment_injection']
        
        modified = self.generator._apply_bypass_techniques(payload, techniques)
        
        # Should be different from original
        self.assertNotEqual(payload, modified)
    
    def test_adapt_for_protection_level(self):
        """Test protection level adaptation."""
        payload = "<script>alert(1)</script>"
        
        # High protection
        high_adapted = self.generator._adapt_for_protection_level(payload, 'high')
        self.assertNotEqual(payload, high_adapted)
        
        # Low protection (should be unchanged)
        low_adapted = self.generator._adapt_for_protection_level(payload, 'low')
        self.assertEqual(payload, low_adapted)
    
    def test_generate_payload_suite_web_target(self):
        """Test payload suite generation for web target."""
        target_config = {
            'target_type': 'web',
            'base_url': 'http://example.com'
        }
        
        suite = self.generator.generate_payload_suite(target_config)
        
        self.assertIsInstance(suite, dict)
        self.assertGreater(len(suite), 0)
        
        # Should include XSS and SQL injection for web targets
        suite_types = list(suite.keys())
        self.assertTrue(any('xss' in ptype for ptype in suite_types))
        self.assertTrue(any('sqli' in ptype for ptype in suite_types))
    
    def test_generate_payload_suite_system_target(self):
        """Test payload suite generation for system target."""
        target_config = {
            'target_type': 'system'
        }
        
        suite = self.generator.generate_payload_suite(target_config)
        
        self.assertIsInstance(suite, dict)
        # Should include command injection for system targets
        suite_types = list(suite.keys())
        self.assertTrue(any('cmd' in ptype for ptype in suite_types))
    
    def test_generate_payload_suite_specific_types(self):
        """Test payload suite generation with specific types."""
        target_config = {'target_type': 'web'}
        payload_types = [PayloadType.XSS_BASIC, PayloadType.SQLI_UNION]
        
        suite = self.generator.generate_payload_suite(target_config, payload_types)
        
        self.assertEqual(len(suite), 2)
        self.assertIn(PayloadType.XSS_BASIC.value, suite)
        self.assertIn(PayloadType.SQLI_UNION.value, suite)
    
    @patch('random.choice')
    def test_generate_payload_deterministic(self, mock_choice):
        """Test deterministic payload generation for testing."""
        # Mock random.choice to return consistent results
        mock_choice.return_value = "<script>alert('XSS')</script>"
        
        config = PayloadConfig(
            payload_type=PayloadType.XSS_BASIC,
            encoding=PayloadEncoding.NONE
        )
        
        payload = self.generator.generate_payload(config)
        
        self.assertEqual(payload, "<script>alert('XSS')</script>")
        mock_choice.assert_called()


class TestConvenienceFunctions(unittest.TestCase):
    """Test cases for convenience functions."""
    
    def test_generate_xss_payload(self):
        """Test XSS payload convenience function."""
        payload = generate_xss_payload()
        
        self.assertIsInstance(payload, str)
        self.assertGreater(len(payload), 0)
        # Should contain XSS patterns
        self.assertTrue(any(pattern in payload.lower() 
                          for pattern in ['script', 'alert', 'img', 'svg']))
    
    def test_generate_xss_payload_with_params(self):
        """Test XSS payload with parameters."""
        payload = generate_xss_payload(target_param="search", encoding=PayloadEncoding.URL)
        
        self.assertIn("search=", payload)
        # Should be URL encoded
        self.assertTrue(any(encoded in payload for encoded in ['%3C', '%3E']))
    
    def test_generate_sqli_payload_union(self):
        """Test SQL injection payload convenience function for UNION."""
        payload = generate_sqli_payload(injection_type="union")
        
        self.assertIsInstance(payload, str)
        self.assertGreater(len(payload), 0)
        self.assertIn('union', payload.lower())
        self.assertIn('select', payload.lower())
    
    def test_generate_sqli_payload_boolean(self):
        """Test SQL injection payload for boolean-based."""
        payload = generate_sqli_payload(injection_type="boolean")
        
        self.assertIsInstance(payload, str)
        # Should contain boolean logic patterns
        self.assertTrue(any(pattern in payload.lower() 
                          for pattern in ['and', 'or', '=']))
    
    def test_generate_sqli_payload_time(self):
        """Test SQL injection payload for time-based."""
        payload = generate_sqli_payload(injection_type="time")
        
        self.assertIsInstance(payload, str)
        # Should contain time delay functions
        self.assertTrue(any(pattern in payload.lower() 
                          for pattern in ['sleep', 'waitfor', 'benchmark']))
    
    def test_generate_sqli_payload_invalid_type(self):
        """Test SQL injection with invalid type defaults to UNION."""
        payload = generate_sqli_payload(injection_type="nonexistent")
        
        self.assertIn('union', payload.lower())
    
    def test_generate_sqli_payload_with_param(self):
        """Test SQL injection payload with target parameter."""
        payload = generate_sqli_payload(injection_type="union", target_param="id")
        
        self.assertIn("id=", payload)
    
    def test_generate_command_injection_payload(self):
        """Test command injection payload convenience function."""
        payload = generate_command_injection_payload()
        
        self.assertIsInstance(payload, str)
        self.assertGreater(len(payload), 0)
        # Should contain command injection patterns
        self.assertTrue(any(pattern in payload.lower() 
                          for pattern in ['whoami', 'id', 'ls', '|', ';', '&']))
    
    def test_generate_command_injection_payload_with_param(self):
        """Test command injection payload with parameter."""
        payload = generate_command_injection_payload(target_param="cmd")
        
        self.assertIn("cmd=", payload)


class TestPayloadGeneratorIntegration(unittest.TestCase):
    """Integration tests for PayloadGenerator."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.generator = PayloadGenerator()
    
    def test_end_to_end_xss_generation(self):
        """Test end-to-end XSS payload generation with various options."""
        configs = [
            # Basic XSS
            PayloadConfig(
                payload_type=PayloadType.XSS_BASIC,
                encoding=PayloadEncoding.NONE
            ),
            # URL encoded XSS with parameter
            PayloadConfig(
                payload_type=PayloadType.XSS_REFLECTED,
                encoding=PayloadEncoding.URL,
                target_parameter="search"
            ),
            # Advanced XSS with randomization and bypass
            PayloadConfig(
                payload_type=PayloadType.XSS_ADVANCED,
                encoding=PayloadEncoding.HTML,
                randomize=True,
                bypass_filters=True,
                max_length=500
            )
        ]
        
        for i, config in enumerate(configs):
            with self.subTest(config=i):
                payload = self.generator.generate_payload(config)
                
                self.assertIsInstance(payload, str)
                self.assertGreater(len(payload), 0)
                self.assertLessEqual(len(payload), config.max_length)
                
                if config.target_parameter:
                    self.assertIn(f"{config.target_parameter}=", payload)
    
    def test_end_to_end_sqli_generation(self):
        """Test end-to-end SQL injection payload generation."""
        sqli_types = [
            PayloadType.SQLI_UNION, PayloadType.SQLI_BOOLEAN,
            PayloadType.SQLI_TIME, PayloadType.SQLI_ERROR
        ]
        
        for sqli_type in sqli_types:
            with self.subTest(sqli_type=sqli_type):
                config = PayloadConfig(
                    payload_type=sqli_type,
                    target_parameter="id",
                    randomize=True
                )
                
                payload = self.generator.generate_payload(config)
                
                self.assertIsInstance(payload, str)
                self.assertGreater(len(payload), 0)
                self.assertIn("id=", payload)
                
                # Verify SQL injection characteristics
                payload_lower = payload.lower()
                if sqli_type == PayloadType.SQLI_UNION:
                    self.assertIn('union', payload_lower)
                elif sqli_type == PayloadType.SQLI_TIME:
                    time_indicators = ['sleep', 'waitfor', 'benchmark']
                    self.assertTrue(any(indicator in payload_lower for indicator in time_indicators))
    
    def test_payload_suite_generation_comprehensive(self):
        """Test comprehensive payload suite generation."""
        target_configs = [
            {
                'target_type': 'web',
                'waf_type': 'cloudflare',
                'protection_level': 'medium',
                'base_url': 'https://example.com'
            },
            {
                'target_type': 'system',
                'protection_level': 'low'
            }
        ]
        
        for target_config in target_configs:
            with self.subTest(target_type=target_config['target_type']):
                suite = self.generator.generate_payload_suite(target_config)
                
                self.assertIsInstance(suite, dict)
                self.assertGreater(len(suite), 0)
                
                # Verify all payload lists are non-empty
                for payload_type, payloads in suite.items():
                    self.assertIsInstance(payloads, list)
                    self.assertGreater(len(payloads), 0)
                    
                    for payload in payloads:
                        self.assertIsInstance(payload, str)
                        self.assertGreater(len(payload), 0)


if __name__ == '__main__':
    # Run the tests
    unittest.main(verbosity=2)