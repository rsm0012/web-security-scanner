# Web Security Scanner

🔗 **Comprehensive web application security testing suite**

A Python-based security scanner that tests web applications for common vulnerabilities including SQL injection, XSS, security misconfigurations, and more.

## Features

- **SQL Injection Detection** - Tests GET and POST parameters for SQLi vulnerabilities
- **XSS Scanner** - Detects reflected Cross-Site Scripting vulnerabilities
- **Security Headers Analyzer** - Checks for missing or misconfigured HTTP security headers
- **Directory/File Scanner** - Discovers hidden directories and sensitive files
- **SSL/TLS Analyzer** - Evaluates certificate validity and TLS configuration
- **Multi-threaded Scanning** - Fast concurrent scanning capabilities
- **Comprehensive Reporting** - Detailed vulnerability reports with severity ratings

## Installation

### Prerequisites

- Python 3.6+
- pip3

### Setup
```bash
# Clone the repository
git clone https://github.com/rsm0012/web-security-scanner.git
cd web-security-scanner

# Install dependencies
pip3 install -r requirements.txt
```

## Usage

### Full Security Scan
```bash
python3 src/main.py -u https://example.com -m all
```

### SQL Injection Testing
```bash
# Test URL parameters
python3 src/main.py -u https://example.com/page?id=1 -m sqli

# Test specific parameters
python3 src/main.py -u https://example.com/search -m sqli --params "q,page"

# Test POST parameters
python3 src/main.py -u https://example.com/login -m sqli --post-data "username=admin&password=test"
```

### XSS Scanning
```bash
python3 src/main.py -u https://example.com/search?q=test -m xss
```

### Security Headers Analysis
```bash
python3 src/main.py -u https://example.com -m headers
```

### Directory Scanning
```bash
# Use built-in wordlist
python3 src/main.py -u https://example.com -m dir

# Use custom wordlist
python3 src/main.py -u https://example.com -m dir --wordlist custom_paths.txt

# Adjust thread count for faster scanning
python3 src/main.py -u https://example.com -m dir --threads 20
```

### SSL/TLS Analysis
```bash
python3 src/main.py -u https://example.com -m ssl
```

### Multiple Modules
```bash
# Run specific modules
python3 src/main.py -u https://example.com -m sqli,xss,headers

# Save results to file
python3 src/main.py -u https://example.com -m all -o results.json
```

## Command-Line Options
```
-u, --url              Target URL (required)
-m, --modules          Modules to run: all, sqli, xss, headers, dir, ssl (comma-separated)
--params               Specific parameters to test (comma-separated)
--post-data            POST data in format: param1=value1&param2=value2
--wordlist             Custom wordlist file for directory scanning
--threads              Number of threads for scanning (default: 10)
-o, --output           Save results to JSON file
```

## Modules

### SQL Injection Scanner
- Tests both GET and POST parameters
- Uses 20+ common SQL injection payloads
- Detects error-based and time-based SQLi
- Identifies database error messages in responses

### XSS Scanner
- Tests for reflected XSS vulnerabilities
- Uses various XSS payloads including script tags, event handlers, and encoded variants
- Checks if payloads are reflected and potentially executable
- Severity ratings based on exploitability

### Security Headers Analyzer
- Checks for 7+ critical security headers
- Identifies information disclosure headers
- Validates HTTPS implementation
- Calculates security score (0-100)
- Provides specific recommendations for each missing header

### Directory Scanner
- Multi-threaded for fast scanning
- 40+ common paths including admin panels, backups, config files
- Detects sensitive file exposure (.git, .env, database backups)
- Categorizes findings by sensitivity
- Support for custom wordlists

### SSL/TLS Analyzer
- Certificate validation and expiration checking
- TLS version and cipher suite analysis
- Tests for weak protocols (SSLv2, SSLv3, TLS 1.0/1.1)
- Detects certificate name mismatches
- Identifies weak cipher suites

## Example Output
```
[*] Target URL: https://example.com

╔═══════════════════════════════════════════════════════════════╗
║             Web Security Scanner v1.0                         ║
║     Comprehensive Web Application Security Testing           ║
╚═══════════════════════════════════════════════════════════════╝

============================================================
SQL INJECTION SCANNER
============================================================
Target: https://example.com/page?id=1

[*] Testing parameter: id
[!] VULNERABLE: id with payload: ' OR '1'='1

============================================================
SQL Injection vulnerabilities found: 1
============================================================

============================================================
SECURITY HEADERS ANALYZER
============================================================
[-] MISSING: Strict-Transport-Security [HIGH]
[-] MISSING: Content-Security-Policy [HIGH]
[+] X-Frame-Options: SAMEORIGIN

Security Score: 42.9/100

======================================================================
                        SCAN COMPLETE
======================================================================
[!] SQL Injection vulnerabilities: 1
[!] Missing security headers: 5
======================================================================
```

## Security Note

**⚠️ IMPORTANT: Authorized Use Only**

This tool is designed for:
- Security professionals conducting authorized penetration tests
- Students learning about web application security
- Developers testing their own applications
- Bug bounty hunters with proper authorization

**Do NOT use this tool on websites you don't own or don't have explicit permission to test.** Unauthorized security testing may be illegal in your jurisdiction and could result in criminal charges.

## Technical Details

- **Language**: Python 3
- **Key Libraries**: requests (HTTP), ssl (certificate analysis), urllib3
- **Threading**: Concurrent scanning for improved performance
- **Detection Methods**: Error-based, time-based, reflection-based
- **Payload Database**: 20+ SQLi payloads, 15+ XSS payloads

## Roadmap

- [ ] Blind SQL injection detection
- [ ] DOM-based XSS scanning
- [ ] CSRF token analysis
- [ ] Authentication bypass testing
- [ ] File upload vulnerability testing
- [ ] SSRF detection
- [ ] API security testing
- [ ] HTML report generation
- [ ] Integration with vulnerability databases (CVE)

## Contributing

Pull requests welcome! Areas for contribution:
- Additional vulnerability detection modules
- Improved payload databases
- Better error handling
- Performance optimizations

## License

MIT License - Free for educational and authorized security testing purposes

## Author

Built for web application security education and authorized penetration testing

## Disclaimer

This tool is provided for educational and authorized security testing purposes only. The author assumes no liability for misuse or damage caused by this tool. Users are solely responsible for complying with all applicable laws and regulations. Always obtain explicit written permission before testing any system you do not own.

## Learning Resources

To better understand the vulnerabilities this tool detects:
- OWASP Top 10: https://owasp.org/www-project-top-ten/
- PortSwigger Web Security Academy: https://portswigger.net/web-security
- OWASP Testing Guide: https://owasp.org/www-project-web-security-testing-guide/
