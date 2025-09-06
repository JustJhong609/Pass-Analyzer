import re
import math
import hashlib
from typing import Dict, List, Tuple
from dataclasses import dataclass

@dataclass
class PasswordAnalysis:
    """Data class to store password analysis results"""
    password: str
    length: int
    strength_score: float
    strength_level: str
    entropy: float
    has_uppercase: bool
    has_lowercase: bool
    has_numbers: bool
    has_symbols: bool
    common_patterns: List[str]
    recommendations: List[str]
    estimated_crack_time: str
    is_common: bool

class PasswordAnalyzer:
    """
    A comprehensive password analyzer that evaluates password strength,
    security, and provides recommendations for improvement.
    """
    
    def __init__(self):
        self.common_passwords = self._load_common_passwords()
        self.common_patterns = [
            r'(.)\1{2,}',  # Repeated characters (aaa, 111, etc.)
            r'(012|123|234|345|456|567|678|789|890)',  # Sequential numbers
            r'(abc|bcd|cde|def|efg|fgh|ghi|hij|ijk|jkl|klm|lmn|mno|nop|opq|pqr|qrs|rst|stu|tuv|uvw|vwx|wxy|xyz)',  # Sequential letters
            r'(qwerty|asdf|zxcv|1234|password|admin)',  # Keyboard patterns and common words
            r'^(.{1,3})\1+$',  # Repeated short patterns
        ]
    
    def _load_common_passwords(self) -> set:
        """Load a set of common passwords for checking"""
        # In a real implementation, you'd load this from a file
        return {
            'password', '123456', '123456789', 'qwerty', 'abc123',
            'password123', 'admin', 'letmein', 'welcome', 'monkey',
            'dragon', 'master', 'hello', 'login', 'pass', 'shadow',
            'jordan23', 'superman', 'batman', 'trustno1', 'hunter',
            '12345678', '1234567890', 'football', 'baseball', 'welcome123'
        }
    
    def calculate_entropy(self, password: str) -> float:
        """Calculate the entropy of a password"""
        if not password:
            return 0.0
        
        # Determine character set size
        char_set_size = 0
        if re.search(r'[a-z]', password):
            char_set_size += 26
        if re.search(r'[A-Z]', password):
            char_set_size += 26
        if re.search(r'[0-9]', password):
            char_set_size += 10
        if re.search(r'[!@#$%^&*()_+\-=\[\]{};\':"\\|,.<>\/?`~]', password):
            char_set_size += 32
        
        if char_set_size == 0:
            return 0.0
        
        # Entropy = log2(charset_size^length)
        entropy = len(password) * math.log2(char_set_size)
        return entropy
    
    def detect_patterns(self, password: str) -> List[str]:
        """Detect common patterns in passwords"""
        patterns_found = []
        
        for pattern in self.common_patterns:
            if re.search(pattern, password.lower()):
                if 'repeated characters' not in [p for p in patterns_found]:
                    if pattern == r'(.)\1{2,}':
                        patterns_found.append('repeated characters')
                    elif 'sequential' in pattern:
                        patterns_found.append('sequential characters')
                    elif 'qwerty' in pattern:
                        patterns_found.append('keyboard patterns')
                    elif 'repeated short patterns' not in patterns_found and pattern == r'^(.{1,3})\1+$':
                        patterns_found.append('repeated short patterns')
        
        # Check for dates
        if re.search(r'\b(19|20)\d{2}\b', password):
            patterns_found.append('contains year')
        
        # Check for common number patterns
        if re.search(r'(111|222|333|444|555|666|777|888|999|000)', password):
            patterns_found.append('repeated digits')
        
        return patterns_found
    
    def estimate_crack_time(self, entropy: float) -> str:
        """Estimate time to crack password based on entropy"""
        # Assuming 1 billion guesses per second
        guesses_per_second = 1e9
        total_combinations = 2 ** entropy
        
        # Time to crack = combinations / (2 * guesses_per_second)
        # Divided by 2 because on average, password is found halfway through
        seconds = total_combinations / (2 * guesses_per_second)
        
        if seconds < 1:
            return "Less than 1 second"
        elif seconds < 60:
            return f"{int(seconds)} seconds"
        elif seconds < 3600:
            return f"{int(seconds/60)} minutes"
        elif seconds < 86400:
            return f"{int(seconds/3600)} hours"
        elif seconds < 31536000:
            return f"{int(seconds/86400)} days"
        elif seconds < 31536000000:
            return f"{int(seconds/31536000)} years"
        else:
            return "Millions of years"
    
    def generate_recommendations(self, analysis_data: Dict) -> List[str]:
        """Generate recommendations based on password analysis"""
        recommendations = []
        
        if analysis_data['length'] < 8:
            recommendations.append("Use at least 8 characters (12+ recommended)")
        elif analysis_data['length'] < 12:
            recommendations.append("Consider using 12 or more characters for better security")
        
        if not analysis_data['has_uppercase']:
            recommendations.append("Include uppercase letters (A-Z)")
        
        if not analysis_data['has_lowercase']:
            recommendations.append("Include lowercase letters (a-z)")
        
        if not analysis_data['has_numbers']:
            recommendations.append("Include numbers (0-9)")
        
        if not analysis_data['has_symbols']:
            recommendations.append("Include special symbols (!@#$%^&*)")
        
        if analysis_data['common_patterns']:
            recommendations.append("Avoid predictable patterns like sequences or repetitions")
        
        if analysis_data['is_common']:
            recommendations.append("Avoid common passwords - use a unique combination")
        
        if analysis_data['entropy'] < 50:
            recommendations.append("Increase complexity to improve entropy")
        
        return recommendations
    
    def calculate_strength_score(self, password: str, entropy: float, 
                                has_patterns: bool, is_common: bool) -> Tuple[float, str]:
        """Calculate overall password strength score and level"""
        score = 0.0
        
        # Length scoring (0-30 points)
        length_score = min(30, len(password) * 3)
        score += length_score
        
        # Entropy scoring (0-40 points)
        entropy_score = min(40, entropy * 0.5)
        score += entropy_score
        
        # Character variety scoring (0-20 points)
        variety_score = 0
        if re.search(r'[a-z]', password):
            variety_score += 5
        if re.search(r'[A-Z]', password):
            variety_score += 5
        if re.search(r'[0-9]', password):
            variety_score += 5
        if re.search(r'[!@#$%^&*()_+\-=\[\]{};\':"\\|,.<>\/?`~]', password):
            variety_score += 5
        score += variety_score
        
        # Penalties
        if has_patterns:
            score -= 20
        if is_common:
            score -= 30
        if len(password) < 6:
            score -= 25
        
        # Normalize to 0-100
        score = max(0, min(100, score))
        
        # Determine strength level
        if score >= 80:
            level = "Very Strong"
        elif score >= 60:
            level = "Strong"
        elif score >= 40:
            level = "Moderate"
        elif score >= 20:
            level = "Weak"
        else:
            level = "Very Weak"
        
        return score, level
    
    def analyze_password(self, password: str) -> PasswordAnalysis:
        """
        Perform comprehensive analysis of a password
        
        Args:
            password (str): The password to analyze
            
        Returns:
            PasswordAnalysis: Complete analysis results
        """
        if not password:
            return PasswordAnalysis(
                password="", length=0, strength_score=0.0, strength_level="Very Weak",
                entropy=0.0, has_uppercase=False, has_lowercase=False, 
                has_numbers=False, has_symbols=False, common_patterns=[],
                recommendations=["Please enter a password"], estimated_crack_time="Instantly",
                is_common=False
            )
        
        # Basic analysis
        length = len(password)
        has_uppercase = bool(re.search(r'[A-Z]', password))
        has_lowercase = bool(re.search(r'[a-z]', password))
        has_numbers = bool(re.search(r'[0-9]', password))
        has_symbols = bool(re.search(r'[!@#$%^&*()_+\-=\[\]{};\':"\\|,.<>\/?`~]', password))
        
        # Advanced analysis
        entropy = self.calculate_entropy(password)
        common_patterns = self.detect_patterns(password)
        is_common = password.lower() in self.common_passwords
        
        # Create analysis data dictionary for recommendations
        analysis_data = {
            'length': length,
            'has_uppercase': has_uppercase,
            'has_lowercase': has_lowercase,
            'has_numbers': has_numbers,
            'has_symbols': has_symbols,
            'common_patterns': common_patterns,
            'entropy': entropy,
            'is_common': is_common
        }
        
        # Calculate strength
        strength_score, strength_level = self.calculate_strength_score(
            password, entropy, bool(common_patterns), is_common
        )
        
        # Generate recommendations
        recommendations = self.generate_recommendations(analysis_data)
        
        # Estimate crack time
        estimated_crack_time = self.estimate_crack_time(entropy)
        
        return PasswordAnalysis(
            password=password,
            length=length,
            strength_score=strength_score,
            strength_level=strength_level,
            entropy=entropy,
            has_uppercase=has_uppercase,
            has_lowercase=has_lowercase,
            has_numbers=has_numbers,
            has_symbols=has_symbols,
            common_patterns=common_patterns,
            recommendations=recommendations,
            estimated_crack_time=estimated_crack_time,
            is_common=is_common
        )
    
    def check_breach_simulation(self, password: str) -> Dict[str, any]:
        """
        Simulate checking if password has been in data breaches
        In a real implementation, this would check against APIs like HaveIBeenPwned
        """
        # Simulate some passwords being "found" in breaches
        breached_passwords = {
            'password123': 50000,
            'qwerty': 25000,
            '123456': 100000,
            'admin': 15000
        }
        
        password_hash = hashlib.sha1(password.encode()).hexdigest().upper()
        
        if password.lower() in breached_passwords:
            return {
                'found_in_breach': True,
                'occurrence_count': breached_passwords[password.lower()],
                'hash': password_hash
            }
        
        return {
            'found_in_breach': False,
            'occurrence_count': 0,
            'hash': password_hash
        }
