import requests
from typing import List, Dict
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

class DirectoryScanner:
    """Brute-force directories and files"""
    
    # Common directories and files to check
    COMMON_PATHS = [
        'admin', 'administrator', 'login', 'wp-admin', 'phpmyadmin',
        'backup', 'backups', 'old', 'temp', 'tmp', 'test',
        'dev', 'development', 'staging', 'demo',
        'config', 'configuration', 'settings',
        'upload', 'uploads', 'files', 'images',
        'api', 'v1', 'v2',
        'private', 'secret', 'hidden',
        'logs', 'log',
        '.git', '.svn', '.env', '.htaccess', '.htpasswd',
        'robots.txt', 'sitemap.xml', 'crossdomain.xml',
        'web.config', 'php.ini', 'phpinfo.php',
        'backup.sql', 'database.sql', 'db.sql',
        'backup.zip', 'backup.tar.gz', 'backup.tar',
        'config.php', 'configuration.php', 'settings.php',
        'README.md', 'CHANGELOG.md', 'LICENSE',
        'composer.json', 'package.json', 'yarn.lock',
    ]
    
    def __init__(self, target_url: str, timeout: int = 5, threads: int = 10):
        self.target_url = target_url.rstrip('/')
        self.timeout = timeout
        self.threads = threads
        self.found_paths = []
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        })
    
    def check_path(self, path: str) -> Dict:
        """Check if a path exists"""
        url = f"{self.target_url}/{path}"
        
        try:
            response = self.session.get(url, timeout=self.timeout, allow_redirects=False)
            
            # Consider these status codes as "found"
            if response.status_code in [200, 201, 204, 301, 302, 307, 401, 403]:
                size = len(response.content)
                return {
                    'path': path,
                    'url': url,
                    'status': response.status_code,
                    'size': size,
                    'found': True
                }
        except requests.exceptions.RequestException:
            pass
        
        return {'path': path, 'found': False}
    
    def scan(self, custom_paths: List[str] = None, use_common: bool = True) -> Dict:
        """Scan for directories and files"""
        print(f"\n{'='*60}")
        print("DIRECTORY & FILE SCANNER")
        print(f"{'='*60}")
        print(f"Target: {self.target_url}")
        print(f"Threads: {self.threads}\n")
        
        # Build path list
        paths_to_check = []
        if use_common:
            paths_to_check.extend(self.COMMON_PATHS)
        if custom_paths:
            paths_to_check.extend(custom_paths)
        
        print(f"[*] Checking {len(paths_to_check)} paths...\n")
        
        # Use threading for faster scanning
        found_count = 0
        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {executor.submit(self.check_path, path): path 
                      for path in paths_to_check}
            
            for future in as_completed(futures):
                result = future.result()
                if result['found']:
                    found_count += 1
                    self.found_paths.append(result)
                    
                    # Color code by status
                    status = result['status']
                    if status == 200:
                        color = '\033[92m'  # Green
                    elif status in [301, 302, 307]:
                        color = '\033[94m'  # Blue
                    elif status in [401, 403]:
                        color = '\033[93m'  # Yellow
                    else:
                        color = '\033[0m'   # Default
                    
                    reset = '\033[0m'
                    print(f"{color}[+] [{status}] {result['url']} ({result['size']} bytes){reset}")
        
        # Summary
        print(f"\n{'='*60}")
        print(f"Found {found_count} accessible paths")
        print(f"{'='*60}\n")
        
        # Categorize findings
        sensitive_findings = []
        for item in self.found_paths:
            path = item['path'].lower()
            if any(keyword in path for keyword in ['.git', '.env', 'config', 'backup', 'database', '.sql', 'phpinfo']):
                sensitive_findings.append(item)
        
        if sensitive_findings:
            print(f"\033[91m[!] {len(sensitive_findings)} potentially sensitive files/directories found!\033[0m\n")
        
        return {
            'target': self.target_url,
            'total_checked': len(paths_to_check),
            'total_found': found_count,
            'found_paths': self.found_paths,
            'sensitive_findings': sensitive_findings
        }
