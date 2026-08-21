import urllib.parse
import logging

logger = logging.getLogger("WebSecureCSRF")

# Typical anti-CSRF form input names
CSRF_TOKEN_NAMES = [
    'csrf_token',
    'csrftoken',
    '_token',
    'authenticity_token',
    'csrf',
    'xsrf_token',
    '__requestverificationtoken'
]

def scan_for_csrf(session, url, forms, response_headers=None):
    """Scan the forms on a page for missing CSRF protection mechanisms"""
    findings = []
    
    # 1. Evaluate form parameters for CSRF tokens
    for form in forms:
        method = form['method']
        
        # CSRF is only critical on state-changing methods (POST, PUT, DELETE)
        if method in ['POST', 'PUT', 'DELETE']:
            inputs = form['inputs']
            action = form['form_action']
            
            has_csrf_token = False
            token_val = ""
            token_field = ""
            
            for inp in inputs:
                name_lower = inp['name'].lower()
                if name_lower in CSRF_TOKEN_NAMES or 'csrf' in name_lower or 'xsrf' in name_lower:
                    has_csrf_token = True
                    token_field = inp['name']
                    token_val = inp['value']
                    break
                    
            # If token exists, check for low entropy (e.g. static/predictable value or empty)
            is_weak = False
            weak_reason = ""
            if has_csrf_token:
                if not token_val:
                    is_weak = True
                    weak_reason = "anti-CSRF token exists but is empty."
                elif len(token_val) < 8:
                    is_weak = True
                    weak_reason = f"anti-CSRF token value '{token_val}' is too short/predictable."
                elif token_val.lower() in ['true', 'false', '1', '123', 'abc', 'test']:
                    is_weak = True
                    weak_reason = f"anti-CSRF token value '{token_val}' uses a common placeholder."
            
            if not has_csrf_token:
                logger.info(f"[+] CSRF Vulnerability: Form at {url} submitting to {action} lacks anti-CSRF token!")
                findings.append({
                    'vuln_type': 'Cross-Site Request Forgery (CSRF)',
                    'url': url,
                    'parameter': None,
                    'severity': 'High',
                    'evidence': f"Form action: '{action}' method: '{method}' does not include any anti-CSRF input fields.",
                    'remediation': "Implement an anti-CSRF token verification flow. Generate a high-entropy, cryptographically secure token tied to the user session, inject it into all state-changing HTML forms, and validate it on the server."
                })
            elif is_weak:
                logger.info(f"[+] CSRF Vulnerability: Form at {url} uses a weak CSRF token configuration!")
                findings.append({
                    'vuln_type': 'Weak CSRF Protection Configuration',
                    'url': url,
                    'parameter': token_field,
                    'severity': 'Medium',
                    'evidence': f"CSRF token input field '{token_field}' found, but: {weak_reason}",
                    'remediation': "Ensure anti-CSRF tokens are generated using strong cryptographically secure random number generators (e.g., Python secrets module) and are re-evaluated per request or session lifecycle."
                })

    # 2. Check Set-Cookie headers for SameSite attribute (additional layer of protection)
    if response_headers:
        cookie_header = response_headers.get('Set-Cookie') or response_headers.get('set-cookie')
        if cookie_header:
            cookie_lower = cookie_header.lower()
            if 'samesite' not in cookie_lower:
                logger.info(f"[+] Weak Cookie configuration: Session cookie at {url} missing SameSite attribute!")
                findings.append({
                    'vuln_type': 'Cookie Missing SameSite Attribute',
                    'url': url,
                    'parameter': 'Set-Cookie',
                    'severity': 'Medium',
                    'evidence': f"Set-Cookie header: '{cookie_header}' lacks a 'SameSite' attribute.",
                    'remediation': "Set the 'SameSite' attribute (Lax or Strict) on all HTTP cookies, particularly session identifiers, to restrict browsers from attaching credentials to third-party initiated requests."
                })
                
    return findings
