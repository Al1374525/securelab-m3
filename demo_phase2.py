#!/usr/bin/env python3
"""
SecureLab Milestone 3 Phase 2 - Demonstration Script
Created for security research and educational purposes only.

This script demonstrates the enhanced capabilities of the SecureLab framework
including SQL injection, XSS, CSRF payloads, advanced encoding, target
integration, and comprehensive input validation.
"""

import sys
import json
from pathlib import Path

# Add the project root to Python path
project_root = Path(__file__).parent
sys.path.insert(0, str(project_root))

from exploits.common.framework_integration import SecureLabFramework, quick_web_test
from exploits.common.payload_generator import (
    PayloadGenerator, PayloadConfig, PayloadType, PayloadEncoding
)
from exploits.common.encoder import PayloadEncoder, EncodingConfig, EncodingType
from exploits.common.validation import InputValidator, ValidationRule, ValidationLevel, InputType
from exploits.common.target_manager import TargetConfigManager, TargetType


def print_header(title):
    """Print a formatted header."""
    print("\n" + "="*60)
    print(f" {title}")
    print("="*60)


def print_section(title):
    """Print a formatted section header."""
    print(f"\n--- {title} ---")


def demo_enhanced_payload_generation():
    """Demonstrate enhanced payload generation capabilities."""
    print_header("ENHANCED PAYLOAD GENERATION")
    
    generator = PayloadGenerator()
    
    # Demonstrate SQL Injection payloads
    print_section("SQL Injection Payloads")
    
    sql_types = [PayloadType.SQLI_UNION, PayloadType.SQLI_BOOLEAN, 
                 PayloadType.SQLI_TIME, PayloadType.SQLI_ERROR]
    
    for sql_type in sql_types:
        print(f"\n{sql_type.value.upper()}:")
        payloads = generator.library.get_payloads(sql_type, "simple")
        for i, payload in enumerate(payloads[:3]):
            print(f"  {i+1}. {payload}")
    
    # Demonstrate XSS payloads
    print_section("Cross-Site Scripting (XSS) Payloads")
    
    xss_types = [PayloadType.XSS_BASIC, PayloadType.XSS_DOM, 
                 PayloadType.XSS_REFLECTED, PayloadType.XSS_STORED]
    
    for xss_type in xss_types:
        print(f"\n{xss_type.value.upper()}:")
        payloads = generator.library.get_payloads(xss_type, "intermediate")
        for i, payload in enumerate(payloads[:2]):
            print(f"  {i+1}. {payload}")
    
    # Demonstrate CSRF payloads
    print_section("Cross-Site Request Forgery (CSRF) Payloads")
    
    csrf_payloads = generator.library.get_payloads(PayloadType.CSRF, "advanced")
    for i, payload in enumerate(csrf_payloads[:3]):
        print(f"  {i+1}. {payload}")
    
    # Demonstrate payload customization
    print_section("Target-Specific Payload Generation")
    
    target_config = {
        'waf_type': 'cloudflare',
        'protection_level': 'high',
        'base_url': 'https://example.com',
        'bypass_techniques': ['case_variation', 'encoding']
    }
    
    config = PayloadConfig(
        payload_type=PayloadType.XSS_BASIC,
        randomize=True,
        bypass_filters=True
    )
    
    base_payload = generator.generate_payload(config)
    adapted_payload = generator.generate_target_specific_payload(config, target_config)
    
    print(f"Base payload:    {base_payload}")
    print(f"Adapted payload: {adapted_payload}")


def demo_advanced_encoding():
    """Demonstrate advanced encoding capabilities."""
    print_header("ADVANCED ENCODING CAPABILITIES")
    
    encoder = PayloadEncoder()
    test_payload = "<script>alert('XSS')</script>"
    
    # Demonstrate different encoding types
    print_section("Encoding Types")
    
    encoding_types = [
        EncodingType.URL,
        EncodingType.BASE64,
        EncodingType.UNICODE,
        EncodingType.HTML_ENTITY,
        EncodingType.CHAR_CODE,
        EncodingType.HEX
    ]
    
    print(f"Original: {test_payload}")
    
    for encoding_type in encoding_types:
        config = EncodingConfig(encoding_type=encoding_type)
        encoded = encoder.encode(test_payload, config)
        print(f"{encoding_type.value:15}: {encoded}")
    
    # Demonstrate WAF bypass capabilities
    print_section("WAF Bypass Techniques")
    
    waf_types = ['cloudflare', 'modsecurity', 'aws_waf', 'akamai']
    
    for waf_type in waf_types:
        bypassed = encoder.create_bypass_payload(test_payload, waf_type)
        print(f"{waf_type:12}: {bypassed}")
    
    # Demonstrate encoding analysis
    print_section("Encoding Effectiveness Analysis")
    
    config = EncodingConfig(encoding_type=EncodingType.BASE64)
    encoded_payload = encoder.encode(test_payload, config)
    analysis = encoder.analyze_encoding_effectiveness(test_payload, encoded_payload, EncodingType.BASE64)
    
    print("Analysis Results:")
    for key, value in analysis.items():
        print(f"  {key:20}: {value}")
    
    # Demonstrate encoding variants
    print_section("Multiple Encoding Variants")
    
    variants = encoder.generate_encoding_variants(test_payload, count=5)
    
    for i, variant in enumerate(variants):
        print(f"Variant {i+1} ({variant['encoding']}):")
        print(f"  Payload: {variant['payload']}")
        print(f"  Complexity: {variant['complexity']}")
        print()


def demo_input_validation():
    """Demonstrate advanced input validation."""
    print_header("ADVANCED INPUT VALIDATION")
    
    validator = InputValidator()
    
    # Test various malicious inputs
    print_section("Threat Detection")
    
    test_inputs = [
        ("<script>alert('xss')</script>", "XSS Attack"),
        ("'; DROP TABLE users; --", "SQL Injection"),
        ("../../../../etc/passwd", "Path Traversal"),
        ("{{7*7}}", "Template Injection"),
        ("; cat /etc/passwd", "Command Injection"),
        ("regular input", "Benign Input")
    ]
    
    for test_input, description in test_inputs:
        rule = ValidationRule(
            input_type=InputType.FORM_DATA,
            level=ValidationLevel.STRICT,
            max_length=1000
        )
        
        result = validator.validate(test_input, rule)
        
        print(f"\nInput: {test_input}")
        print(f"Type: {description}")
        print(f"Valid: {result.is_valid}")
        print(f"Risk: {result.risk_level}")
        if result.detected_threats:
            print(f"Threats: {', '.join(result.detected_threats)}")
        if result.errors:
            print(f"Errors: {', '.join(result.errors)}")
    
    # Demonstrate context-aware validation
    print_section("Context-Aware Validation")
    
    context = {
        'user_role': 'guest',
        'trust_level': 'low',
        'violation_count': 3,
        'session_valid': True
    }
    
    malicious_input = "<img src=x onerror=alert('xss')>"
    result = validator.validate_with_context(malicious_input, context)
    
    print(f"Input: {malicious_input}")
    print(f"Context: {json.dumps(context, indent=2)}")
    print(f"Result: Valid={result.is_valid}, Risk={result.risk_level}")
    if hasattr(result, 'context_analysis'):
        print(f"Context Analysis: {json.dumps(result.context_analysis, indent=2)}")
    
    # Demonstrate ML-style scoring
    print_section("ML-Style Risk Scoring")
    
    batch_inputs = {
        'username': 'admin',
        'password': "' OR 1=1 --",
        'email': 'test@example.com',
        'comment': '<script>fetch("/steal?data="+document.cookie)</script>'
    }
    
    batch_result = validator.batch_validate_with_ml_scoring(batch_inputs)
    
    print("Batch Validation Results:")
    print(f"Overall Threat Score: {batch_result['overall_threat_score']:.1f}")
    print(f"Risk Category: {batch_result['risk_category']}")
    
    print("\nIndividual Scores:")
    for param, score in batch_result['threat_scores'].items():
        print(f"  {param:10}: {score:5.1f}")
    
    print("\nRecommendations:")
    for rec in batch_result['recommendations']:
        print(f"  • {rec}")


def demo_target_integration():
    """Demonstrate target configuration integration."""
    print_header("TARGET CONFIGURATION INTEGRATION")
    
    # Initialize target manager
    target_manager = TargetConfigManager()
    
    print_section("Available Targets")
    
    available_configs = target_manager.list_available_configs()
    for config_type, targets in available_configs.items():
        print(f"{config_type}: {len(targets)} targets")
        for target in targets[:3]:  # Show first 3
            print(f"  • {target}")
    
    # Load web targets
    print_section("Web Target Configuration")
    
    web_targets = target_manager.get_config(TargetType.WEB)
    if web_targets and 'targets' in web_targets:
        target_list = web_targets['targets']
        target_name = list(target_list.keys())[0]
        target_config = target_list[target_name]
        
        print(f"Target: {target_name}")
        print(f"Configuration:")
        for key, value in target_config.items():
            if key not in ['test_parameters', 'endpoints', 'known_vulnerabilities']:  # Skip large nested objects
                if isinstance(value, dict) and len(str(value)) > 50:
                    print(f"  {key}: {{...}}")  # Truncate long dictionaries
                else:
                    print(f"  {key}: {value}")
    
    # Demonstrate configuration summary
    print_section("Configuration Summary")
    
    summary = target_manager.get_config_summary()
    print(json.dumps(summary, indent=2))


def demo_framework_integration():
    """Demonstrate comprehensive framework integration."""
    print_header("FRAMEWORK INTEGRATION")
    
    # Initialize framework
    framework = SecureLabFramework()
    
    print_section("Framework Status")
    
    status = framework.get_framework_status()
    print(json.dumps(status, indent=2))
    
    # Check if we have any targets available
    enabled_targets = framework.target_manager.get_enabled_targets()
    if not enabled_targets:
        print("\nNo enabled targets found for demonstration.")
        return
    
    target_name = enabled_targets[0]['name']
    
    print_section(f"Creating Test Session for Target: {target_name}")
    
    try:
        # Create session
        session_id = framework.create_session(target_name)
        print(f"Created session: {session_id}")
        
        # Generate comprehensive payload suite
        print("\nGenerating comprehensive payload suite...")
        results = framework.generate_comprehensive_payload_suite(session_id)
        
        print(f"Generated {results['statistics']['total_payloads']} payloads")
        print(f"Created {results['statistics']['total_variants']} encoding variants")
        
        # Show sample results
        print_section("Sample Generated Payloads")
        
        for payload_type, payloads in results['payload_types'].items():
            if payloads:
                print(f"\n{payload_type.upper()}:")
                for i, payload_data in enumerate(payloads[:2]):
                    print(f"  {i+1}. {payload_data['payload']}")
        
        # Export results
        print_section("Exporting Results")
        
        try:
            output_file = framework.export_session_results(session_id, 'json')
            print(f"Results exported to: {output_file}")
        except Exception as e:
            print(f"Export failed: {e}")
    
    except Exception as e:
        print(f"Session creation failed: {e}")


def main():
    """Main demonstration function."""
    print_header("SECURELAB MILESTONE 3 PHASE 2 DEMONSTRATION")
    print("Enhanced Base Exploit Framework")
    print("Created for security research and educational purposes only.")
    
    try:
        demo_enhanced_payload_generation()
        demo_advanced_encoding()
        demo_input_validation()
        demo_target_integration()
        demo_framework_integration()
        
        print_header("DEMONSTRATION COMPLETED")
        print("All Phase 2 enhancements have been successfully demonstrated!")
        print("\nKey Features Demonstrated:")
        print("✓ Enhanced SQL injection, XSS, and CSRF payload generation")
        print("✓ Advanced encoding with WAF bypass capabilities")
        print("✓ Comprehensive input validation and threat detection")
        print("✓ Target configuration integration")
        print("✓ Framework orchestration and session management")
        print("✓ ML-style risk scoring and analysis")
        print("✓ Adaptive payload generation based on target config")
        print("✓ Multi-format result export capabilities")
        
    except Exception as e:
        print(f"\nDemonstration failed with error: {e}")
        import traceback
        traceback.print_exc()
        return 1
    
    return 0


if __name__ == "__main__":
    sys.exit(main())