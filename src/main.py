#!/usr/bin/env python3
"""
Web Security Scanner
Comprehensive web application security testing suite
"""

import sys
import os
import argparse
from urllib.parse import urlparse

# Add parent directory to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from modules.sql_injection import SQLInjectionScanner
from modules.xss_scanner import XSSScanner
from modules.security_headers import SecurityHeadersAnalyzer
from modules.directory_scanner import DirectoryScanner
from modules.ssl_analyzer import SSLAnalyzer

def banner():
    """Display tool banner"""
    print("""
╔═══════════════════════════════════════════════════════════════╗
║             Web Security Scanner v1.0                         ║
║     Comprehensive Web Application Security Testing           ║
╚═══════════════════════════════════════════════════════════════╝
    """)

def validate_url(url: str) -> str:
    """Validate and format URL"""
    if not url.startswith(('http://', 'https://')):
        url = 'https://' + url
    
    parsed = urlparse(url)
    if not parsed.netloc:
        raise ValueError("Invalid URL format")
    
    return url

def main():
    banner()
    
    parser = argparse.ArgumentParser(
        description='Web Security Scanner - Comprehensive web application security testing',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Full security scan
  python3 src/main.py -u https://example.com -m all
  
  # SQL injection test only
  python3 src/main.py -u https://example.com/page?id=1 -m sqli
  
  # XSS and header analysis
  python3 src/main.py -u https://example.com -m xss,headers
  
  # Directory scan with custom paths
  python3 src/main.py -u https://example.com -m dir --wordlist custom.txt
  
  # SSL/TLS analysis
  python3 src/main.py -u https://example.com -m ssl
        """
    )
    
    parser.add_argument('-u', '--url', required=True, help='Target URL')
    parser.add_argument('-m', '--modules', default='all',
                       help='Modules to run: all, sqli, xss, headers, dir, ssl (comma-separated)')
    parser.add_argument('--params', help='Parameters to test (comma-separated)')
    parser.add_argument('--post-data', help='POST data in format: param1=value1&param2=value2')
    parser.add_argument('--wordlist', help='Custom wordlist for directory scanning')
    parser.add_argument('--threads', type=int, default=10, help='Number of threads for scanning')
    parser.add_argument('-o', '--output', help='Output file for results')
    
    args = parser.parse_args()
    
    # Validate URL
    try:
        target_url = validate_url(args.url)
    except ValueError as e:
        print(f"[!] Error: {e}")
        sys.exit(1)
    
    print(f"[*] Target URL: {target_url}\n")
    
    # Parse modules
    if args.modules == 'all':
        modules = ['sqli', 'xss', 'headers', 'dir', 'ssl']
    else:
        modules = [m.strip() for m in args.modules.split(',')]
    
    # Parse parameters
    params = None
    if args.params:
        params = [p.strip() for p in args.params.split(',')]
    
    # Parse POST data
    post_data = None
    if args.post_data:
        post_data = {}
        for pair in args.post_data.split('&'):
            if '=' in pair:
                key, value = pair.split('=', 1)
                post_data[key] = value
    
    results = {
        'target': target_url,
        'scans': {}
    }
    
    # Run SQL Injection Scanner
    if 'sqli' in modules:
        try:
            scanner = SQLInjectionScanner(target_url)
            sqli_results = scanner.scan(params=params, post_data=post_data)
            results['scans']['sql_injection'] = sqli_results
        except Exception as e:
            print(f"[!] SQL Injection scan error: {e}\n")
    
    # Run XSS Scanner
    if 'xss' in modules:
        try:
            scanner = XSSScanner(target_url)
            xss_results = scanner.scan(params=params, post_data=post_data)
            results['scans']['xss'] = xss_results
        except Exception as e:
            print(f"[!] XSS scan error: {e}\n")
    
    # Run Security Headers Analyzer
    if 'headers' in modules:
        try:
            analyzer = SecurityHeadersAnalyzer(target_url)
            headers_results = analyzer.analyze()
            results['scans']['security_headers'] = headers_results
        except Exception as e:
            print(f"[!] Headers analysis error: {e}\n")
    
    # Run Directory Scanner
    if 'dir' in modules:
        try:
            custom_paths = None
            if args.wordlist:
                with open(args.wordlist, 'r') as f:
                    custom_paths = [line.strip() for line in f if line.strip()]
            
            scanner = DirectoryScanner(target_url, threads=args.threads)
            dir_results = scanner.scan(custom_paths=custom_paths)
            results['scans']['directory_scan'] = dir_results
        except Exception as e:
            print(f"[!] Directory scan error: {e}\n")
    
    # Run SSL/TLS Analyzer
    if 'ssl' in modules and target_url.startswith('https://'):
        try:
            analyzer = SSLAnalyzer(target_url)
            ssl_results = analyzer.analyze()
            results['scans']['ssl_tls'] = ssl_results
        except Exception as e:
            print(f"[!] SSL/TLS analysis error: {e}\n")
    elif 'ssl' in modules:
        print("[!] SSL/TLS analysis requires HTTPS URL\n")
    
    # Final Summary
    print("\n" + "="*70)
    print(" "*25 + "SCAN COMPLETE")
    print("="*70)
    
    total_vulns = 0
    if 'sql_injection' in results['scans']:
        sqli_count = results['scans']['sql_injection'].get('total_found', 0)
        total_vulns += sqli_count
        if sqli_count > 0:
            print(f"\033[91m[!] SQL Injection vulnerabilities: {sqli_count}\033[0m")
    
    if 'xss' in results['scans']:
        xss_count = results['scans']['xss'].get('total_found', 0)
        total_vulns += xss_count
        if xss_count > 0:
            print(f"\033[91m[!] XSS vulnerabilities: {xss_count}\033[0m")
    
    if 'security_headers' in results['scans']:
        headers_missing = len(results['scans']['security_headers'].get('missing_headers', []))
        if headers_missing > 0:
            print(f"\033[93m[!] Missing security headers: {headers_missing}\033[0m")
    
    if 'directory_scan' in results['scans']:
        sensitive = len(results['scans']['directory_scan'].get('sensitive_findings', []))
        if sensitive > 0:
            print(f"\033[91m[!] Sensitive files/directories: {sensitive}\033[0m")
    
    if 'ssl_tls' in results['scans']:
        ssl_issues = len(results['scans']['ssl_tls'].get('issues', []))
        if ssl_issues > 0:
            print(f"\033[93m[!] SSL/TLS issues: {ssl_issues}\033[0m")
    
    if total_vulns == 0:
        print("\033[92m[+] No critical vulnerabilities found\033[0m")
    
    print("="*70 + "\n")
    
    # Save results if output file specified
    if args.output:
        import json
        with open(args.output, 'w') as f:
            json.dump(results, f, indent=2)
        print(f"[+] Results saved to: {args.output}\n")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n[!] Scan interrupted by user")
        sys.exit(0)
    except Exception as e:
        print(f"\n[!] Error: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
