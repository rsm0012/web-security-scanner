import requests
from typing import Dict, List

class SecurityHeadersAnalyzer:
    """Analyze HTTP security headers"""
    
    # Required security headers and their purposes
    SECURITY_HEADERS = {
        'Strict-Transport-Security': {
            'description': 'Enforces HTTPS connections',
            'severity': 'HIGH',
            'recommendation': 'Add: Strict-Transport-Security: max-age=31536000; includeSubDomains'
        },
        'X-Frame-Options': {
            'description': 'Prevents clickjacking attacks',
            'severity': 'MEDIUM',
            'recommendation': 'Add: X-Frame-Options: DENY or SAMEORIGIN'
        },
        'X-Content-Type-Options': {
            'description': 'Prevents MIME type sniffing',
            'severity': 'MEDIUM',
            'recommendation': 'Add: X-Content-Type-Options: nosniff'
        },
        'Content-Security-Policy': {
            'description': 'Prevents XSS and data injection attacks',
            'severity': 'HIGH',
            'recommendation': "Add: Content-Security-Policy: default-src 'self'"
        },
        'X-XSS-Protection': {
            'description': 'Enables XSS filtering in browsers',
            'severity': 'LOW',
            'recommendation': 'Add: X-XSS-Protection: 1; mode=block'
        },
        'Referrer-Policy': {
            'description': 'Controls referrer information',
            'severity': 'LOW',
            'recommendation': 'Add: Referrer-Policy: no-referrer or strict-origin-when-cross-origin'
        },
        'Permissions-Policy': {
            'description': 'Controls browser features and APIs',
            'severity': 'LOW',
            'recommendation': 'Add: Permissions-Policy: geolocation=(), microphone=(), camera=()'
        }
    }
    
    # Potentially dangerous headers
    DANGEROUS_HEADERS = {
        'Server': 'Reveals server software version',
        'X-Powered-By': 'Reveals technology stack',
        'X-AspNet-Version': 'Reveals ASP.NET version',
        'X-AspNetMvc-Version': 'Reveals ASP.NET MVC version',
    }
    
    def __init__(self, target_url: str, timeout: int = 10):
        self.target_url = target_url
        self.timeout = timeout
        self.missing_headers = []
        self.present_headers = []
        self.dangerous_headers = []
        self.issues = []
    
    def analyze(self) -> Dict:
        """Analyze security headers"""
        print(f"\n{'='*60}")
        print("SECURITY HEADERS ANALYZER")
        print(f"{'='*60}")
        print(f"Target: {self.target_url}\n")
        
        try:
            # Make request
            response = requests.get(self.target_url, timeout=self.timeout, allow_redirects=True)
            headers = response.headers
            
            print(f"[*] HTTP Status: {response.status_code}")
            print(f"[*] Final URL: {response.url}\n")
            
            # Check for required security headers
            print("[*] Checking security headers...\n")
            for header_name, header_info in self.SECURITY_HEADERS.items():
                if header_name in headers:
                    self.present_headers.append({
                        'header': header_name,
                        'value': headers[header_name],
                        'description': header_info['description']
                    })
                    print(f"[+] {header_name}: {headers[header_name]}")
                else:
                    self.missing_headers.append({
                        'header': header_name,
                        'severity': header_info['severity'],
                        'description': header_info['description'],
                        'recommendation': header_info['recommendation']
                    })
                    severity_color = {
                        'HIGH': '\033[91m',
                        'MEDIUM': '\033[93m',
                        'LOW': '\033[94m'
                    }.get(header_info['severity'], '')
                    reset = '\033[0m'
                    print(f"{severity_color}[-] MISSING: {header_name} [{header_info['severity']}]{reset}")
            
            # Check for dangerous headers
            print("\n[*] Checking for information disclosure...\n")
            for header_name, description in self.DANGEROUS_HEADERS.items():
                if header_name in headers:
                    self.dangerous_headers.append({
                        'header': header_name,
                        'value': headers[header_name],
                        'risk': description
                    })
                    print(f"[!] FOUND: {header_name}: {headers[header_name]}")
                    print(f"    Risk: {description}")
            
            # Check HTTPS
            if not self.target_url.startswith('https://'):
                self.issues.append({
                    'type': 'No HTTPS',
                    'severity': 'HIGH',
                    'description': 'Site is not using HTTPS encryption',
                    'recommendation': 'Implement SSL/TLS certificate and redirect HTTP to HTTPS'
                })
                print(f"\n\033[91m[!] HIGH: Site not using HTTPS\033[0m")
            
            # Check for weak CSP
            if 'Content-Security-Policy' in headers:
                csp = headers['Content-Security-Policy']
                if 'unsafe-inline' in csp or 'unsafe-eval' in csp:
                    self.issues.append({
                        'type': 'Weak Content-Security-Policy',
                        'severity': 'MEDIUM',
                        'description': 'CSP contains unsafe-inline or unsafe-eval',
                        'recommendation': 'Remove unsafe-inline and unsafe-eval from CSP'
                    })
                    print(f"\n\033[93m[!] MEDIUM: Weak CSP detected (contains unsafe directives)\033[0m")
            
            # Summary
            print(f"\n{'='*60}")
            print("SUMMARY")
            print(f"{'='*60}")
            print(f"Security headers present: {len(self.present_headers)}")
            print(f"Security headers missing: {len(self.missing_headers)}")
            print(f"Information disclosure headers: {len(self.dangerous_headers)}")
            print(f"Additional issues: {len(self.issues)}")
            print(f"{'='*60}\n")
            
            # Calculate security score
            total_headers = len(self.SECURITY_HEADERS)
            present = len(self.present_headers)
            score = (present / total_headers) * 100
            
            score_color = '\033[92m' if score >= 70 else '\033[93m' if score >= 40 else '\033[91m'
            print(f"{score_color}Security Score: {score:.1f}/100{'\033[0m'}\n")
            
            return {
                'target': self.target_url,
                'status_code': response.status_code,
                'present_headers': self.present_headers,
                'missing_headers': self.missing_headers,
                'dangerous_headers': self.dangerous_headers,
                'issues': self.issues,
                'security_score': score
            }
            
        except requests.exceptions.RequestException as e:
            print(f"[!] Error connecting to target: {e}")
            return {
                'target': self.target_url,
                'error': str(e)
            }
