#!/usr/bin/env python3
"""Simple test runner to check if our tests can import and run basic functionality."""

import sys
import os
from pathlib import Path

# Add project root to path
project_root = Path(__file__).parent
sys.path.insert(0, str(project_root))

def test_imports():
    """Test that all modules can be imported."""
    print("Testing imports...")
    
    try:
        # Test payload generator imports
        from exploits.common.payload_generator import (
            PayloadGenerator, PayloadLibrary, PayloadType, PayloadEncoding
        )
        print("✓ PayloadGenerator modules imported successfully")
        
        # Test utils imports
        from exploits.common.utils import (
            InputValidator, HttpHelper, PayloadEncoder, SecurityUtils, TimeUtils
        )
        print("✓ Utils modules imported successfully")
        
        # Test base exploit import
        from exploits.common.base_exploit import BaseExploit
        print("✓ BaseExploit imported successfully")
        
        # Test example exploits
        from exploits.web.example_xss_exploit import ExampleXSSExploit
        from exploits.web.sqli.union_based_sqli import UnionBasedSQLInjection
        print("✓ Example exploits imported successfully")
        
        return True
        
    except Exception as e:
        print(f"✗ Import failed: {e}")
        return False

def test_basic_functionality():
    """Test basic functionality of key components."""
    print("\nTesting basic functionality...")
    
    try:
        # Test PayloadGenerator
        from exploits.common.payload_generator import PayloadGenerator, PayloadType, PayloadConfig
        
        generator = PayloadGenerator()
        config = PayloadConfig(payload_type=PayloadType.XSS_BASIC)
        payload = generator.generate_payload(config)
        
        assert isinstance(payload, str)
        assert len(payload) > 0
        print("✓ PayloadGenerator basic functionality works")
        
        # Test InputValidator  
        from exploits.common.utils import InputValidator
        
        assert InputValidator.is_valid_port(80)
        assert not InputValidator.is_valid_port(70000)
        print("✓ InputValidator basic functionality works")
        
        # Test SecurityUtils
        from exploits.common.utils import SecurityUtils
        
        token = SecurityUtils.generate_secure_token(16)
        hash_result = SecurityUtils.hash_string("test", "sha256")
        
        assert len(token) == 32  # 16 bytes = 32 hex chars
        assert len(hash_result) == 64  # SHA256 = 64 hex chars
        print("✓ SecurityUtils basic functionality works")
        
        return True
        
    except Exception as e:
        print(f"✗ Basic functionality test failed: {e}")
        import traceback
        traceback.print_exc()
        return False

def test_payload_library():
    """Test payload library has expected content."""
    print("\nTesting payload library...")
    
    try:
        from exploits.common.payload_generator import PayloadLibrary, PayloadType
        
        library = PayloadLibrary()
        
        # Check basic XSS payloads exist
        xss_payloads = library.get_payloads(PayloadType.XSS_BASIC, "simple")
        assert len(xss_payloads) > 0
        print(f"✓ Found {len(xss_payloads)} XSS_BASIC payloads")
        
        # Check SQL injection payloads exist  
        sqli_payloads = library.get_payloads(PayloadType.SQLI_UNION, "simple")
        assert len(sqli_payloads) > 0
        print(f"✓ Found {len(sqli_payloads)} SQLI_UNION payloads")
        
        # Test search functionality
        alert_payloads = library.search_payloads("alert")
        assert len(alert_payloads) > 0
        print(f"✓ Found {len(alert_payloads)} payloads containing 'alert'")
        
        return True
        
    except Exception as e:
        print(f"✗ Payload library test failed: {e}")
        import traceback
        traceback.print_exc()
        return False

def test_encoders():
    """Test payload encoding functionality."""
    print("\nTesting payload encoders...")
    
    try:
        from exploits.common.utils import PayloadEncoder
        
        test_payload = "<script>alert('test')</script>"
        
        # Test different encoding methods
        url_encoded = PayloadEncoder.url_encode(test_payload)
        assert "%3C" in url_encoded  # < should be encoded
        print("✓ URL encoding works")
        
        html_encoded = PayloadEncoder.html_encode(test_payload)
        # Check for HTML entities (the actual implementation might encode & first)
        assert "&lt;" in html_encoded or "&amp;" in html_encoded
        print("✓ HTML encoding works")
        
        base64_encoded = PayloadEncoder.base64_encode(test_payload)
        import base64
        decoded = base64.b64decode(base64_encoded).decode()
        assert decoded == test_payload
        print("✓ Base64 encoding/decoding works")
        
        return True
        
    except Exception as e:
        print(f"✗ Encoder test failed: {e}")
        import traceback
        traceback.print_exc()
        return False

def main():
    """Run all basic tests."""
    print("SecureLab M3 - Basic Functionality Tests")
    print("=" * 50)
    
    tests = [
        test_imports,
        test_basic_functionality, 
        test_payload_library,
        test_encoders
    ]
    
    passed = 0
    total = len(tests)
    
    for test in tests:
        if test():
            passed += 1
    
    print("\n" + "=" * 50)
    print(f"Results: {passed}/{total} tests passed")
    
    if passed == total:
        print("✓ All basic functionality tests passed!")
        print("Framework appears to be working correctly.")
    else:
        print("✗ Some tests failed. Check implementation.")
    
    return 0 if passed == total else 1

if __name__ == "__main__":
    sys.exit(main())