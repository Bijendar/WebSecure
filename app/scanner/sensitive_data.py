import re
import urllib.parse
from app.scanner.utils import make_request
import logging

logger = logging.getLogger("WebSecureSensitiveData")

# Regex patterns for sensitive data discovery
SENSITIVE_PATTERNS = {
    'Google API Key': r'AIza[0-9A-Za-z-_]{35}',
    'Amazon AWS Access Key ID': r'AKIA[0-9A-Z]{16}',
    'Private SSH Key': r'-----BEGIN[ A-Z0-9_-]+PRIVATE KEY-----',
    'Social Security Number (SSN)': r'\b\d{3}-\d{2}-\d{4}\b',
    'Credit Card (Visa/Mastercard)': r'\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14})\b',
    'Generic API Key/Token': r'(?i)(?:key|token|api_key|apikey|secret_key)\s*[:=]\s*["\']([a-zA-Z0-9]{16,64})["\']',
}

# Command Injection payloads
CMD_PAYLOADS = [
    # Basic Linux Command Injection
    ("; id", "uid="),
    ("| id", "uid="),
    ("`id`", "uid="),
    ("$(id)", "uid="),
    # Windows Command Injection
    ("& whoami", "nt authority\\"),
    # Generic command check
    ("; ping -c 3 127.0.0.1", "ping statistics"),
]

def scan_response_for_sensitive_data(url, response_text):
    """Scan HTML/text response body for credentials, private keys, or PII leaks"""
    findings = []
    
    for pattern_name, regex in SENSITIVE_PATTERNS.items():
        matches = re.findall(regex, response_text)
        if matches:
            # Avoid logging the actual sensitive credentials fully
            redacted_matches = [m[:8] + "..." if len(m) > 8 else "..." for m in matches]
            logger.info(f"[+] Sensitive Data Exposed: Discovered {pattern_name} patterns in {url}!")
            findings.append({
                'vuln_type': f"Sensitive Data Exposure: {pattern_name}",
                'url': url,
                'parameter': None,
                'severity': 'High' if 'Key' in pattern_name or 'Secret' in pattern_name else 'Medium',
                'evidence': f"Discovered {len(matches)} instance(s) of pattern matching: {pattern_name}. Redacted match sample: '{redacted_matches[0]}'",
                'remediation': "Ensure sensitive credentials, private API keys, and personal identifier data (PII) are not hardcoded or leaked inside client-accessible HTML response bodies. Store secrets in environment variables."
            })
            
    return findings

def scan_parameter_for_command_injection(session, url, method, param_name, current_params, current_data, timeout):
    """Scan a target input parameter for OS Command Injection vulnerabilities"""
    vulns = []
    
    for payload, signature in CMD_PAYLOADS:
        test_params = current_params.copy() if current_params else {}
        test_data = current_data.copy() if current_data else {}
        
        if method == 'GET':
            test_params[param_name] = f"{current_params.get(param_name, '')}{payload}"
        else:
            test_data[param_name] = f"{current_data.get(param_name, '')}{payload}"
            
        response = make_request(session, url, method=method, params=test_params, data=test_data, timeout=timeout)
        if response is None:
            continue
            
        if signature in response.text.lower():
            logger.info(f"[+] Command Injection vulnerability confirmed on parameter '{param_name}' at {url}!")
            vulns.append({
                'vuln_type': 'OS Command Injection',
                'url': url,
                'parameter': param_name,
                'severity': 'Critical',
                'evidence': f"OS shell execution signature '{signature}' detected in response body when submitting payload '{payload}'",
                'remediation': "Avoid executing system-level shell commands using input variables. Use programming library functions (e.g., Python subprocess with list arguments rather than shell=True), and strict white-list input filter validation."
            })
            return vulns
            
    return vulns

def scan_url_for_sensitive_and_cmd(session, url, response_text, forms, timeout=10):
    """Execute sensitive data checks and Command Injection parameter scanning"""
    findings = []
    
    # 1. Check current response for sensitive patterns
    findings.extend(scan_response_for_sensitive_data(url, response_text))
    
    # 2. Check query params for Command Injection
    parsed_url = urllib.parse.urlparse(url)
    queries = urllib.parse.parse_qs(parsed_url.query)
    
    if queries:
        clean_url = urllib.parse.urlunparse((parsed_url.scheme, parsed_url.netloc, parsed_url.path, '', '', ''))
        base_params = {k: v[0] for k, v in queries.items()}
        
        for param in base_params.keys():
            logger.info(f"Scanning query parameter '{param}' for Command Injection on URL: {clean_url}")
            param_vulns = scan_parameter_for_command_injection(session, clean_url, 'GET', param, base_params, {}, timeout)
            findings.extend(param_vulns)
            
    # 3. Check forms for Command Injection
    for form in forms:
        action_url = form['form_action']
        method = form['method']
        inputs = form['inputs']
        
        # Setup form template values
        form_params = {}
        for inp in inputs:
            if inp['type'] not in ['submit', 'button', 'file']:
                form_params[inp['name']] = inp['value'] or '1'
                
        for inp in inputs:
            if inp['type'] not in ['submit', 'button', 'file']:
                param_name = inp['name']
                logger.info(f"Scanning form parameter '{param_name}' for Command Injection via {method} at {action_url}")
                
                if method == 'GET':
                    param_vulns = scan_parameter_for_command_injection(session, action_url, 'GET', param_name, form_params, {}, timeout)
                else:
                    param_vulns = scan_parameter_for_command_injection(session, action_url, 'POST', param_name, {}, form_params, timeout)
                    
                findings.extend(param_vulns)
                
    return findings
