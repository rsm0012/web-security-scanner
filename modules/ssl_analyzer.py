import ssl
import socket
from datetime import datetime
from typing import Dict
import requests

class SSLAnalyzer:
    """Analyze SSL/TLS configuration and certificate"""
    
    def __init__(self, target_url: str, timeout: int = 10):
        self.target_url = target_url
        self.timeout = timeout
        self.hostname = self._extract_hostname(target_url)
        self.port = 443
        self.issues = []
    
    def _extract_hostname(self, url: str) -> str:
        """Extract hostname from URL"""
        if '://' in url:
            url = url.split('://', 1)[1]
        hostname = url.split('/')[0].split(':')[0]
        return hostname
    
    def analyze(self) -> Dict:
        """Analyze SSL/TLS configuration"""
        print(f"\n{'='*60}")
        print("SSL/TLS ANALYZER")
        print(f"{'='*60}")
        print(f"Target: {self.hostname}:{self.port}\n")
        
        results = {
            'hostname': self.hostname,
            'port': self.port,
            'issues': []
        }
        
        try:
            # Create SSL context
            context = ssl.create_default_context()
            
            # Connect and get certificate
            print("[*] Connecting to server...")
            with socket.create_connection((self.hostname, self.port), timeout=self.timeout) as sock:
                with context.wrap_socket(sock, server_hostname=self.hostname) as ssock:
                    cert = ssock.getpeercert()
                    cipher = ssock.cipher()
                    version = ssock.version()
                    
                    # Analyze certificate
                    print("\n[*] Certificate Information:")
                    print(f"    Subject: {dict(x[0] for x in cert['subject'])}")
                    print(f"    Issuer: {dict(x[0] for x in cert['issuer'])}")
                    
                    # Check expiration
                    not_after = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                    days_until_expiry = (not_after - datetime.now()).days
                    
                    print(f"    Valid Until: {cert['notAfter']}")
                    print(f"    Days Until Expiry: {days_until_expiry}")
                    
                    if days_until_expiry < 30:
                        issue = {
                            'type': 'Certificate Expiring Soon',
                            'severity': 'HIGH' if days_until_expiry < 7 else 'MEDIUM',
                            'description': f'Certificate expires in {days_until_expiry} days'
                        }
                        self.issues.append(issue)
                        print(f"\n\033[93m[!] WARNING: Certificate expires in {days_until_expiry} days\033[0m")
                    
                    results['certificate'] = {
                        'subject': dict(x[0] for x in cert['subject']),
                        'issuer': dict(x[0] for x in cert['issuer']),
                        'valid_from': cert['notBefore'],
                        'valid_until': cert['notAfter'],
                        'days_until_expiry': days_until_expiry
                    }
                    
                    # Check TLS version
                    print(f"\n[*] TLS Configuration:")
                    print(f"    Protocol: {version}")
                    
                    if version in ['TLSv1', 'TLSv1.1', 'SSLv2', 'SSLv3']:
                        issue = {
                            'type': 'Weak TLS Version',
                            'severity': 'HIGH',
                            'description': f'Using outdated protocol: {version}',
                            'recommendation': 'Upgrade to TLS 1.2 or TLS 1.3'
                        }
                        self.issues.append(issue)
                        print(f"\033[91m[!] CRITICAL: Outdated TLS version ({version})\033[0m")
                    else:
                        print(f"\033[92m[+] Good TLS version ({version})\033[0m")
                    
                    # Check cipher suite
                    print(f"    Cipher: {cipher[0]}")
                    print(f"    Bits: {cipher[2]}")
                    
                    weak_ciphers = ['DES', 'RC4', 'MD5', 'NULL', 'EXPORT', 'anon']
                    cipher_name = cipher[0]
                    
                    for weak in weak_ciphers:
                        if weak in cipher_name:
                            issue = {
                                'type': 'Weak Cipher Suite',
                                'severity': 'HIGH',
                                'description': f'Weak cipher detected: {cipher_name}',
                                'recommendation': 'Use strong ciphers like AES-256-GCM'
                            }
                            self.issues.append(issue)
                            print(f"\033[91m[!] CRITICAL: Weak cipher ({cipher_name})\033[0m")
                            break
                    else:
                        print(f"\033[92m[+] Strong cipher suite\033[0m")
                    
                    results['tls_config'] = {
                        'version': version,
                        'cipher': cipher[0],
                        'bits': cipher[2]
                    }
                    
                    # Check for common name mismatch
                    cert_common_name = dict(x[0] for x in cert['subject']).get('commonName', '')
                    if cert_common_name and cert_common_name != self.hostname:
                        # Check SANs (Subject Alternative Names)
                        sans = cert.get('subjectAltName', [])
                        san_matches = any(self.hostname == san[1] or 
                                        (san[1].startswith('*.') and self.hostname.endswith(san[1][1:]))
                                        for san in sans)
                        
                        if not san_matches:
                            issue = {
                                'type': 'Certificate Name Mismatch',
                                'severity': 'HIGH',
                                'description': f'Certificate CN ({cert_common_name}) does not match hostname ({self.hostname})'
                            }
                            self.issues.append(issue)
                            print(f"\n\033[91m[!] WARNING: Certificate name mismatch\033[0m")
            
            # Test for weak protocols
            print("\n[*] Testing protocol support...")
            weak_protocols = self._test_weak_protocols()
            if weak_protocols:
                for protocol in weak_protocols:
                    issue = {
                        'type': 'Weak Protocol Supported',
                        'severity': 'HIGH',
                        'description': f'Server supports weak protocol: {protocol}',
                        'recommendation': f'Disable {protocol}'
                    }
                    self.issues.append(issue)
                    print(f"\033[91m[!] Server supports weak protocol: {protocol}\033[0m")
            
            results['issues'] = self.issues
            
            # Summary
            print(f"\n{'='*60}")
            print("SUMMARY")
            print(f"{'='*60}")
            print(f"SSL/TLS issues found: {len(self.issues)}")
            
            if len(self.issues) == 0:
                print("\033[92m[+] No major SSL/TLS issues detected\033[0m")
            else:
                print("\nIssues by severity:")
                severity_count = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0}
                for issue in self.issues:
                    severity_count[issue.get('severity', 'LOW')] += 1
                
                for severity, count in severity_count.items():
                    if count > 0:
                        print(f"  {severity}: {count}")
            
            print(f"{'='*60}\n")
            
        except ssl.SSLError as e:
            error = f"SSL Error: {e}"
            print(f"\033[91m[!] {error}\033[0m")
            results['error'] = error
            
        except socket.gaierror as e:
            error = f"DNS Error: Cannot resolve {self.hostname}"
            print(f"\033[91m[!] {error}\033[0m")
            results['error'] = error
            
        except Exception as e:
            error = f"Error: {e}"
            print(f"\033[91m[!] {error}\033[0m")
            results['error'] = error
        
        return results
    
    def _test_weak_protocols(self) -> list:
        """Test for support of weak protocols"""
        weak_protocols = []
        protocols_to_test = [
            ('SSLv2', ssl.PROTOCOL_SSLv23),
            ('SSLv3', ssl.PROTOCOL_SSLv23),
            ('TLSv1.0', ssl.PROTOCOL_TLSv1),
            ('TLSv1.1', ssl.PROTOCOL_TLSv1_1),
        ]
        
        for name, protocol in protocols_to_test:
            try:
                context = ssl.SSLContext(protocol)
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
                
                with socket.create_connection((self.hostname, self.port), timeout=2) as sock:
                    with context.wrap_socket(sock) as ssock:
                        weak_protocols.append(name)
            except:
                pass  # Protocol not supported (good!)
        
        return weak_protocols
