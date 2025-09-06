#!/usr/bin/env python3
"""
Password Analyzer CLI
A comprehensive command-line tool for analyzing password strength and security.
"""

import argparse
import getpass
import sys
from colorama import init, Fore, Style
from password_analyzer import PasswordAnalyzer

# Initialize colorama for cross-platform colored output
init(autoreset=True)

class PasswordAnalyzerCLI:
    """Command-line interface for the Password Analyzer"""
    
    def __init__(self):
        self.analyzer = PasswordAnalyzer()
    
    def print_banner(self):
        """Print application banner"""
        banner = f"""
{Fore.CYAN}╔══════════════════════════════════════════════════════════════╗
║                    PASSWORD ANALYZER v1.0                    ║
║              Comprehensive Password Security Tool            ║
╚══════════════════════════════════════════════════════════════╝{Style.RESET_ALL}
"""
        print(banner)
    
    def get_strength_color(self, strength_level: str) -> str:
        """Get color code based on strength level"""
        colors = {
            'Very Strong': Fore.GREEN,
            'Strong': Fore.LIGHTGREEN_EX,
            'Moderate': Fore.YELLOW,
            'Weak': Fore.LIGHTRED_EX,
            'Very Weak': Fore.RED
        }
        return colors.get(strength_level, Fore.WHITE)
    
    def print_analysis_results(self, analysis, show_breach_check=True):
        """Print formatted analysis results"""
        print(f"\n{Fore.CYAN}═══ ANALYSIS RESULTS ═══{Style.RESET_ALL}")
        
        # Basic Information
        print(f"\n{Fore.LIGHTBLUE_EX}📊 Basic Information:{Style.RESET_ALL}")
        print(f"  Length: {analysis.length} characters")
        print(f"  Entropy: {analysis.entropy:.2f} bits")
        
        # Character Types
        print(f"\n{Fore.LIGHTBLUE_EX}🔤 Character Types:{Style.RESET_ALL}")
        print(f"  Uppercase letters: {'✓' if analysis.has_uppercase else '✗'} {Fore.GREEN if analysis.has_uppercase else Fore.RED}")
        print(f"  Lowercase letters: {'✓' if analysis.has_lowercase else '✗'} {Fore.GREEN if analysis.has_lowercase else Fore.RED}")
        print(f"  Numbers: {'✓' if analysis.has_numbers else '✗'} {Fore.GREEN if analysis.has_numbers else Fore.RED}")
        print(f"  Symbols: {'✓' if analysis.has_symbols else '✗'} {Fore.GREEN if analysis.has_symbols else Fore.RED}")
        
        # Strength Assessment
        strength_color = self.get_strength_color(analysis.strength_level)
        print(f"\n{Fore.LIGHTBLUE_EX}💪 Strength Assessment:{Style.RESET_ALL}")
        print(f"  Overall Score: {strength_color}{analysis.strength_score:.1f}/100{Style.RESET_ALL}")
        print(f"  Strength Level: {strength_color}{analysis.strength_level}{Style.RESET_ALL}")
        print(f"  Estimated Crack Time: {Fore.YELLOW}{analysis.estimated_crack_time}{Style.RESET_ALL}")
        
        # Security Issues
        print(f"\n{Fore.LIGHTBLUE_EX}⚠️  Security Issues:{Style.RESET_ALL}")
        if analysis.is_common:
            print(f"  {Fore.RED}• Password found in common passwords list{Style.RESET_ALL}")
        
        if analysis.common_patterns:
            print(f"  {Fore.YELLOW}• Detected patterns:{Style.RESET_ALL}")
            for pattern in analysis.common_patterns:
                print(f"    - {pattern}")
        
        if not analysis.is_common and not analysis.common_patterns:
            print(f"  {Fore.GREEN}• No major security issues detected{Style.RESET_ALL}")
        
        # Breach Check
        if show_breach_check:
            breach_info = self.analyzer.check_breach_simulation(analysis.password)
            print(f"\n{Fore.LIGHTBLUE_EX}🛡️  Breach Check (Simulated):{Style.RESET_ALL}")
            if breach_info['found_in_breach']:
                print(f"  {Fore.RED}• Found in {breach_info['occurrence_count']:,} breaches{Style.RESET_ALL}")
                print(f"  {Fore.RED}• This password has been compromised - change it immediately!{Style.RESET_ALL}")
            else:
                print(f"  {Fore.GREEN}• Not found in common breach databases{Style.RESET_ALL}")
        
        # Recommendations
        if analysis.recommendations:
            print(f"\n{Fore.LIGHTBLUE_EX}💡 Recommendations:{Style.RESET_ALL}")
            for i, recommendation in enumerate(analysis.recommendations, 1):
                print(f"  {i}. {recommendation}")
        
        print(f"\n{Fore.CYAN}════════════════════════════{Style.RESET_ALL}")
    
    def analyze_single_password(self, password: str = None):
        """Analyze a single password"""
        if not password:
            print(f"\n{Fore.YELLOW}Enter password to analyze (input will be hidden):{Style.RESET_ALL}")
            password = getpass.getpass("Password: ")
        
        if not password:
            print(f"{Fore.RED}No password provided.{Style.RESET_ALL}")
            return
        
        print(f"\n{Fore.CYAN}Analyzing password...{Style.RESET_ALL}")
        analysis = self.analyzer.analyze_password(password)
        self.print_analysis_results(analysis)
    
    def batch_analyze(self, passwords: list):
        """Analyze multiple passwords"""
        print(f"\n{Fore.CYAN}Analyzing {len(passwords)} passwords...{Style.RESET_ALL}")
        
        results = []
        for i, password in enumerate(passwords, 1):
            print(f"\n{Fore.LIGHTCYAN_EX}--- Password {i} ---{Style.RESET_ALL}")
            analysis = self.analyzer.analyze_password(password)
            results.append(analysis)
            self.print_analysis_results(analysis, show_breach_check=False)
        
        # Summary
        print(f"\n{Fore.CYAN}═══ BATCH ANALYSIS SUMMARY ═══{Style.RESET_ALL}")
        strength_counts = {}
        for result in results:
            strength_counts[result.strength_level] = strength_counts.get(result.strength_level, 0) + 1
        
        for strength, count in strength_counts.items():
            color = self.get_strength_color(strength)
            print(f"  {color}{strength}: {count} password(s){Style.RESET_ALL}")
    
    def interactive_mode(self):
        """Run in interactive mode"""
        print(f"\n{Fore.LIGHTGREEN_EX}Interactive Mode - Type 'quit' to exit{Style.RESET_ALL}")
        
        while True:
            try:
                print(f"\n{Fore.YELLOW}Enter password to analyze (or 'quit' to exit):{Style.RESET_ALL}")
                password = getpass.getpass("Password: ")
                
                if password.lower() in ['quit', 'exit', 'q']:
                    print(f"{Fore.CYAN}Goodbye!{Style.RESET_ALL}")
                    break
                
                if password:
                    analysis = self.analyzer.analyze_password(password)
                    self.print_analysis_results(analysis)
                else:
                    print(f"{Fore.YELLOW}No password entered. Try again.{Style.RESET_ALL}")
                    
            except KeyboardInterrupt:
                print(f"\n{Fore.CYAN}Goodbye!{Style.RESET_ALL}")
                break
            except EOFError:
                print(f"\n{Fore.CYAN}Goodbye!{Style.RESET_ALL}")
                break

def main():
    """Main function to handle command-line arguments"""
    parser = argparse.ArgumentParser(
        description="Comprehensive Password Security Analyzer",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py                          # Interactive mode
  python main.py -p "mypassword123"       # Analyze single password
  python main.py --batch pass1 pass2      # Analyze multiple passwords
  python main.py --generate-report        # Generate security report
        """
    )
    
    parser.add_argument(
        '-p', '--password',
        type=str,
        help='Single password to analyze'
    )
    
    parser.add_argument(
        '--batch',
        nargs='+',
        help='Analyze multiple passwords'
    )
    
    parser.add_argument(
        '-i', '--interactive',
        action='store_true',
        help='Run in interactive mode'
    )
    
    parser.add_argument(
        '--no-banner',
        action='store_true',
        help='Skip banner display'
    )
    
    args = parser.parse_args()
    
    # Initialize CLI
    cli = PasswordAnalyzerCLI()
    
    # Show banner unless suppressed
    if not args.no_banner:
        cli.print_banner()
    
    try:
        # Handle different modes
        if args.password:
            cli.analyze_single_password(args.password)
        elif args.batch:
            cli.batch_analyze(args.batch)
        elif args.interactive or len(sys.argv) == 1:
            cli.interactive_mode()
        else:
            parser.print_help()
            
    except KeyboardInterrupt:
        print(f"\n{Fore.CYAN}Operation cancelled by user.{Style.RESET_ALL}")
        sys.exit(0)
    except Exception as e:
        print(f"{Fore.RED}Error: {str(e)}{Style.RESET_ALL}")
        sys.exit(1)

if __name__ == "__main__":
    main()
