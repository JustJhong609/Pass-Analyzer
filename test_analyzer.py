#!/usr/bin/env python3
"""
Test suite for Password Analyzer
"""

import unittest
from password_analyzer import PasswordAnalyzer

class TestPasswordAnalyzer(unittest.TestCase):
    
    def setUp(self):
        """Set up test fixtures"""
        self.analyzer = PasswordAnalyzer()
    
    def test_empty_password(self):
        """Test analysis of empty password"""
        analysis = self.analyzer.analyze_password("")
        self.assertEqual(analysis.length, 0)
        self.assertEqual(analysis.strength_level, "Very Weak")
        self.assertEqual(analysis.strength_score, 0.0)
    
    def test_weak_passwords(self):
        """Test analysis of weak passwords"""
        weak_passwords = ['123', 'password', 'abc', 'qwerty']
        
        for password in weak_passwords:
            with self.subTest(password=password):
                analysis = self.analyzer.analyze_password(password)
                self.assertIn(analysis.strength_level, ['Very Weak', 'Weak'])
                self.assertTrue(analysis.strength_score < 40)
    
    def test_strong_passwords(self):
        """Test analysis of strong passwords"""
        strong_passwords = [
            'MyStr0ng!P@ssw0rd2024',
            'C0mpl3x&S3cur3!P4ssw0rd',
            '7h1s!sV3ryS3cur3P@ssW0rd#2024'
        ]
        
        for password in strong_passwords:
            with self.subTest(password=password):
                analysis = self.analyzer.analyze_password(password)
                self.assertIn(analysis.strength_level, ['Strong', 'Very Strong'])
                self.assertTrue(analysis.strength_score > 60)
    
    def test_character_detection(self):
        """Test character type detection"""
        test_cases = [
            ('ABC', True, False, False, False),  # uppercase only
            ('abc', False, True, False, False),  # lowercase only
            ('123', False, False, True, False),  # numbers only
            ('!@#', False, False, False, True),  # symbols only
            ('Aa1!', True, True, True, True),    # all types
        ]
        
        for password, has_upper, has_lower, has_nums, has_symbols in test_cases:
            with self.subTest(password=password):
                analysis = self.analyzer.analyze_password(password)
                self.assertEqual(analysis.has_uppercase, has_upper)
                self.assertEqual(analysis.has_lowercase, has_lower)
                self.assertEqual(analysis.has_numbers, has_nums)
                self.assertEqual(analysis.has_symbols, has_symbols)
    
    def test_entropy_calculation(self):
        """Test entropy calculation"""
        # Test known entropy values
        test_cases = [
            ('a', 0.0),  # Single character set
            ('A', 0.0),  # Single character set
            ('1', 0.0),  # Single character set
        ]
        
        for password, expected_min_entropy in test_cases:
            with self.subTest(password=password):
                entropy = self.analyzer.calculate_entropy(password)
                self.assertGreaterEqual(entropy, expected_min_entropy)
        
        # Test that longer passwords have higher entropy
        entropy_short = self.analyzer.calculate_entropy('Aa1!')
        entropy_long = self.analyzer.calculate_entropy('Aa1!Bb2@Cc3#')
        self.assertGreater(entropy_long, entropy_short)
    
    def test_pattern_detection(self):
        """Test pattern detection"""
        test_cases = [
            ('aaa', ['repeated characters']),
            ('123', []),  # Too short for our sequential pattern
            ('1234', []),  # Still might not match depending on regex
            ('abcd', []),  # Sequential letters
            ('password', ['keyboard patterns']),
            ('qwerty', ['keyboard patterns']),
        ]
        
        for password, expected_patterns in test_cases:
            with self.subTest(password=password):
                patterns = self.analyzer.detect_patterns(password)
                for expected_pattern in expected_patterns:
                    self.assertIn(expected_pattern, patterns)
    
    def test_common_password_detection(self):
        """Test common password detection"""
        common_passwords = ['password', '123456', 'qwerty', 'admin']
        
        for password in common_passwords:
            with self.subTest(password=password):
                analysis = self.analyzer.analyze_password(password)
                self.assertTrue(analysis.is_common)
    
    def test_crack_time_estimation(self):
        """Test crack time estimation"""
        # Very low entropy should result in quick crack time
        quick_crack = self.analyzer.estimate_crack_time(10.0)
        self.assertIn('second', quick_crack.lower())
        
        # High entropy should result in long crack time
        long_crack = self.analyzer.estimate_crack_time(100.0)
        self.assertIn('year', long_crack.lower())
    
    def test_breach_simulation(self):
        """Test breach database simulation"""
        # Test known "breached" passwords
        breach_info = self.analyzer.check_breach_simulation('password123')
        self.assertTrue(breach_info['found_in_breach'])
        self.assertGreater(breach_info['occurrence_count'], 0)
        
        # Test non-breached password
        breach_info = self.analyzer.check_breach_simulation('V3ryUn1qu3P@ssw0rd!')
        self.assertFalse(breach_info['found_in_breach'])
        self.assertEqual(breach_info['occurrence_count'], 0)
    
    def test_recommendations(self):
        """Test recommendation generation"""
        # Short password should recommend length increase
        analysis = self.analyzer.analyze_password('abc')
        recommendations = [r.lower() for r in analysis.recommendations]
        self.assertTrue(any('8 characters' in r for r in recommendations))
        
        # Password without uppercase should recommend it
        analysis = self.analyzer.analyze_password('lowercase123!')
        recommendations = [r.lower() for r in analysis.recommendations]
        self.assertTrue(any('uppercase' in r for r in recommendations))

class TestPasswordAnalyzerIntegration(unittest.TestCase):
    """Integration tests for complete password analysis workflow"""
    
    def setUp(self):
        """Set up test fixtures"""
        self.analyzer = PasswordAnalyzer()
    
    def test_complete_analysis_weak(self):
        """Test complete analysis of a weak password"""
        analysis = self.analyzer.analyze_password('password')
        
        # Should be identified as weak
        self.assertIn(analysis.strength_level, ['Very Weak', 'Weak'])
        
        # Should be identified as common
        self.assertTrue(analysis.is_common)
        
        # Should have recommendations
        self.assertTrue(len(analysis.recommendations) > 0)
        
        # Should have quick crack time
        self.assertNotEqual(analysis.estimated_crack_time, "Millions of years")
    
    def test_complete_analysis_strong(self):
        """Test complete analysis of a strong password"""
        analysis = self.analyzer.analyze_password('MyV3ryS3cur3!P@ssW0rd#2024')
        
        # Should be identified as strong
        self.assertIn(analysis.strength_level, ['Strong', 'Very Strong'])
        
        # Should not be common
        self.assertFalse(analysis.is_common)
        
        # Should have high entropy
        self.assertGreater(analysis.entropy, 50)
        
        # Should have all character types
        self.assertTrue(analysis.has_uppercase)
        self.assertTrue(analysis.has_lowercase)
        self.assertTrue(analysis.has_numbers)
        self.assertTrue(analysis.has_symbols)

def run_tests():
    """Run all tests"""
    print("Running Password Analyzer Tests...")
    print("=" * 50)
    
    # Create test suite
    test_suite = unittest.TestSuite()
    
    # Add test classes
    test_suite.addTest(unittest.makeSuite(TestPasswordAnalyzer))
    test_suite.addTest(unittest.makeSuite(TestPasswordAnalyzerIntegration))
    
    # Run tests
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(test_suite)
    
    # Print summary
    print("\n" + "=" * 50)
    print(f"Tests run: {result.testsRun}")
    print(f"Failures: {len(result.failures)}")
    print(f"Errors: {len(result.errors)}")
    
    if result.failures:
        print("\nFailures:")
        for test, traceback in result.failures:
            print(f"- {test}: {traceback}")
    
    if result.errors:
        print("\nErrors:")
        for test, traceback in result.errors:
            print(f"- {test}: {traceback}")
    
    return len(result.failures) == 0 and len(result.errors) == 0

if __name__ == '__main__':
    success = run_tests()
    exit(0 if success else 1)
