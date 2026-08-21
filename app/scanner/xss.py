import urllib.parse
from app.scanner.utils import make_request
import logging

logger = logging.getLogger("WebSecureXSS")

# Standard XSS injection testing strings
XSS_PAYLOADS = [
    # Basic script tag
    "<script>alert(1)</script>",
    # Script tag with capital letters
    "<ScRiPt>alert(1)</ScRiPt>",
    # Image onerror trigger
    "<img src=x onerror=alert(1)>",
    # SVG onload trigger
    "<svg onload=alert(1)>",
    # Input event execution
    "\" onfocus=\"alert(1)\" autofocus=\"",
    # JavaScript scheme URL
    "javascript:alert(1)"
]

def scan_parameter_for_xss(session, url, method, param_name, current_params, current_data, timeout):
    """Scan a target parameter for Cross-Site Scripting (Reflected)"""
    vulns = []
    
    for payload in XSS_PAYLOADS:
        test_params = current_params.copy() if current_params else {}
        test_data = current_data.copy() if current_data else {}
        
        if method == 'GET':
            test_params[param_name] = payload
        else:
            test_data[param_name] = payload
            
        response = make_request(session, url, method=method, params=test_params, data=test_data, timeout=timeout)
        if response is None:
            continue
            
        # Check if the payload is reflected in the raw HTML unescaped
        if payload in response.text:
            logger.info(f"[+] Reflected XSS vulnerability confirmed on parameter '{param_name}' at {url}!")
            vulns.append({
                'vuln_type': 'Cross-Site Scripting (Reflected XSS)',
                'url': url,
                'parameter': param_name,
                'severity': 'High',
                'evidence': f"Injected script payload '{payload}' reflected directly without escaping in response body.",
                'remediation': "Contextually escape all dynamic user inputs before rendering them in the HTML DOM. Use framework rendering utilities (e.g. Jinja2 templates double braces or React JSX) which escape outputs by default."
            })
            return vulns
            
    return vulns

def scan_url_for_xss(session, url, forms, timeout=10):
    """Examine URL query parameters and forms for XSS injection entry points"""
    findings = []
    
    # 1. Scan query parameters in URL
    parsed_url = urllib.parse.urlparse(url)
    queries = urllib.parse.parse_qs(parsed_url.query)
    
    if queries:
        clean_url = urllib.parse.urlunparse((parsed_url.scheme, parsed_url.netloc, parsed_url.path, '', '', ''))
        base_params = {k: v[0] for k, v in queries.items()}
        
        for param in base_params.keys():
            logger.info(f"Scanning query parameter '{param}' for XSS on URL: {clean_url}")
            param_vulns = scan_parameter_for_xss(session, clean_url, 'GET', param, base_params, {}, timeout)
            findings.extend(param_vulns)
            
    # 2. Scan forms linked to this page
    for form in forms:
        action_url = form['form_action']
        method = form['method']
        inputs = form['inputs']
        
        # Setup form template values
        form_params = {}
        for inp in inputs:
            if inp['type'] not in ['submit', 'button', 'file']:
                form_params[inp['name']] = inp['value'] or 'test'
                
        for inp in inputs:
            if inp['type'] not in ['submit', 'button', 'file']:
                param_name = inp['name']
                logger.info(f"Scanning form parameter '{param_name}' for XSS via {method} at {action_url}")
                
                if method == 'GET':
                    param_vulns = scan_parameter_for_xss(session, action_url, 'GET', param_name, form_params, {}, timeout)
                else:
                    param_vulns = scan_parameter_for_xss(session, action_url, 'POST', param_name, {}, form_params, timeout)
                    
                findings.extend(param_vulns)
                
    return findings
