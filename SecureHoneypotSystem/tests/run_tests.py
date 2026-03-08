#!/usr/bin/env python3
"""
Test Runner for Honeypot System Unit Tests
"""

import unittest
import sys
import os

# Add project directories to path
sys.path.append(os.path.dirname(__file__))
sys.path.append(os.path.join(os.path.dirname(__file__), '..'))

# Import test modules
from unit.test_attack_logger import TestAttackLogger
from unit.test_brute_force_detector import TestBruteForceDetector
from unit.test_threat_intelligence import TestThreatIntelligence


def create_test_suite():
    """Create test suite with all test cases."""
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    
    # Add test cases
    suite.addTest(loader.loadTestsFromTestCase(TestAttackLogger))
    suite.addTest(loader.loadTestsFromTestCase(TestBruteForceDetector))
    suite.addTest(loader.loadTestsFromTestCase(TestThreatIntelligence))
    
    return suite


def run_tests():
    """Run all unit tests."""
    print("🧪 Running Honeypot System Unit Tests")
    print("=" * 50)
    
    # Create test suite
    suite = create_test_suite()
    
    # Create test runner
    runner = unittest.TextTestRunner(verbosity=2, buffer=True)
    
    # Run tests
    result = runner.run(suite)
    
    # Print summary
    print("\n" + "=" * 50)
    print("📊 Test Results Summary:")
    print(f"Tests Run: {result.testsRun}")
    print(f"Failures: {len(result.failures)}")
    print(f"Errors: {len(result.errors)}")
    print(f"Success Rate: {((result.testsRun - len(result.failures) - len(result.errors)) / result.testsRun * 100):.1f}%")
    
    if result.failures:
        print("\n❌ Failures:")
        for test, traceback in result.failures:
            print(f"  - {test}: {traceback}")
    
    if result.errors:
        print("\n💥 Errors:")
        for test, traceback in result.errors:
            print(f"  - {test}: {traceback}")
    
    if result.wasSuccessful():
        print("\n✅ All tests passed successfully!")
        return True
    else:
        print("\n❌ Some tests failed!")
        return False


if __name__ == '__main__':
    success = run_tests()
    sys.exit(0 if success else 1)
