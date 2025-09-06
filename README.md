# Password Analyzer 🔐

A comprehensive Python-based password security analyzer that evaluates password strength, detects common patterns, and provides security recommendations.

## Features

### 🔍 **Comprehensive Analysis**
- **Password Strength Assessment**: Multi-factor scoring system (0-100)
- **Entropy Calculation**: Mathematical measure of password randomness
- **Character Type Detection**: Uppercase, lowercase, numbers, symbols
- **Pattern Recognition**: Detects common patterns and vulnerabilities
- **Crack Time Estimation**: Estimates time to crack based on entropy
- **Breach Database Simulation**: Checks against common compromised passwords

### 💪 **Strength Categories**
- **Very Strong** (80-100): Excellent security
- **Strong** (60-79): Good security
- **Moderate** (40-59): Average security
- **Weak** (20-39): Poor security
- **Very Weak** (0-19): Unacceptable security

### 🎯 **Pattern Detection**
- Repeated characters (aaa, 111, etc.)
- Sequential characters (abc, 123, etc.)
- Keyboard patterns (qwerty, asdf, etc.)
- Common passwords and variations
- Date patterns and repeated digits

### 🛡️ **Security Features**
- Simulated breach database checking
- SHA-1 hash generation for privacy
- Secure password input (hidden typing)
- Comprehensive security recommendations

## Installation

### Prerequisites
- Python 3.7 or higher
- pip (Python package installer)

### Setup
1. Clone the repository:
   ```bash
   git clone https://github.com/JustJhong609/Pass-Analyzer.git
   cd Pass-Analyzer
   ```

2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

## Usage

### Interactive Mode (Recommended)
```bash
python main.py
```
This launches an interactive session where you can analyze multiple passwords securely.

### Single Password Analysis
```bash
python main.py -p "your_password_here"
```

### Batch Analysis
```bash
python main.py --batch "password1" "password2" "password3"
```

### Command Line Options
```bash
python main.py -h  # Show help
python main.py -i  # Force interactive mode
python main.py --no-banner  # Skip banner display
```

## Example Output

```
╔══════════════════════════════════════════════════════════════╗
║                    PASSWORD ANALYZER v1.0                    ║
║              Comprehensive Password Security Tool            ║
╚══════════════════════════════════════════════════════════════╝

═══ ANALYSIS RESULTS ═══

📊 Basic Information:
  Length: 18 characters
  Entropy: 95.23 bits

🔤 Character Types:
  Uppercase letters: ✓ 
  Lowercase letters: ✓ 
  Numbers: ✓ 
  Symbols: ✓ 

💪 Strength Assessment:
  Overall Score: 95.2/100
  Strength Level: Very Strong
  Estimated Crack Time: Millions of years

⚠️  Security Issues:
  • No major security issues detected

🛡️  Breach Check (Simulated):
  • Not found in common breach databases

💡 Recommendations:
  • Password meets all security requirements!
```

## Testing

Run the comprehensive test suite:
```bash
python test_analyzer.py
```

The test suite includes:
- Unit tests for all core functions
- Integration tests for complete workflows
- Edge case testing
- Performance verification

## Project Structure

```
Pass-Analyzer/
├── main.py                 # CLI interface and main application
├── password_analyzer.py    # Core analysis engine
├── test_analyzer.py        # Comprehensive test suite
├── requirements.txt        # Python dependencies
└── README.md              # Documentation
```

## Technical Details

### Entropy Calculation
The analyzer calculates entropy using the formula:
```
Entropy = length × log₂(charset_size)
```

Where charset_size is determined by the character types present:
- Lowercase letters: 26 characters
- Uppercase letters: 26 characters  
- Numbers: 10 characters
- Symbols: 32 characters

### Strength Scoring Algorithm
The strength score (0-100) is calculated using:
- **Length Score** (0-30 points): Based on password length
- **Entropy Score** (0-40 points): Based on calculated entropy
- **Character Variety** (0-20 points): Bonus for using different character types
- **Penalties**: Deductions for patterns, common passwords, short length

### Pattern Detection
Uses regular expressions to identify:
- Repeated character sequences
- Sequential patterns (numbers and letters)
- Keyboard patterns
- Common password variations
- Date patterns

## Security Considerations

### Privacy Protection
- Passwords are never stored or logged
- Input is hidden during typing (using getpass)
- Only password hashes are generated (for breach simulation)
- No network communication with external services

### Limitations
- Breach checking is simulated (not connected to real breach databases)
- Pattern detection may not catch all sophisticated patterns
- Entropy calculation assumes truly random character selection

## Contributing

1. Fork the repository
2. Create a feature branch
3. Add tests for new functionality
4. Ensure all tests pass
5. Submit a pull request

## Future Enhancements

- [ ] Real breach database integration (HaveIBeenPwned API)
- [ ] Password generation with customizable requirements
- [ ] Dictionary attack simulation
- [ ] Multi-language support
- [ ] Web interface
- [ ] Password strength visualization
- [ ] Export analysis reports

## License

This project is licensed under the MIT License - see the LICENSE file for details.

## Disclaimer

This tool is for educational and security assessment purposes only. Always use strong, unique passwords for your accounts and consider using a password manager for optimal security.

## Support

If you encounter issues or have questions:
1. Check the existing issues on GitHub
2. Create a new issue with detailed information
3. Include your Python version and operating system

---

**Remember**: The best password is one that is long, complex, unique, and unknown to anyone but you! 🔒