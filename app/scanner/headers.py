import logging

logger = logging.getLogger("WebSecureHeaders")

# Standard security headers to evaluate
SECURITY_HEADERS = {
    'Content-Security-Policy': {
        'severity': 'Medium',
        'remediation': 'Define a Content-Security-Policy (CSP) header to restrict the origins of loaded assets (scripts, styles, connections, frames). Avoid using wildcard (*) policies.',
        'desc': 'Protects against XSS and clickjacking attacks.'
    },
    'Strict-Transport-Security': {
        'severity': 'Medium',
        'remediation': 'Enable HTTP Strict Transport Security (HSTS) by setting the Strict-Transport-Security header (e.g. max-age=31536000; includeSubDomains) to force browsers to connect via HTTPS only.',
        'desc': 'Prevents SSL-stripping and man-in-the-middle attacks.'
    },
    'X-Frame-Options': {
        'severity': 'Low',
        'remediation': 'Add the X-Frame-Options header with value DENY or SAMEORIGIN to prevent the application from being embedded inside a frame on third-party sites.',
        'desc': 'Protects against clickjacking attacks.'
    },
    'X-Content-Type-Options': {
        'severity': 'Low',
        'remediation': 'Add X-Content-Type-Options: nosniff header to prevent browsers from MIME-sniffing files away from their declared Content-Type.',
        'desc': 'Protects against user-uploaded script execution.'
    },
    'Referrer-Policy': {
        'severity': 'Low',
        'remediation': 'Configure Referrer-Policy header (e.g., no-referrer-when-downgrade or strict-origin-when-cross-origin) to control how much referrer details are disclosed.',
        'desc': 'Controls leakage of referral path data.'
    }
}

def scan_security_headers(url, response_headers):
    """Scan response headers to check compliance with security recommendations"""
    findings = []
    
    # Standardize casing
    normalized_headers = {k.lower(): v for k, v in response_headers.items()}
    
    for header, meta in SECURITY_HEADERS.items():
        header_lower = header.lower()
        
        if header_lower not in normalized_headers:
            logger.info(f"[+] Security Header missing: '{header}' at {url}")
            findings.append({
                'vuln_type': f"Missing Security Header: {header}",
                'url': url,
                'parameter': header,
                'severity': meta['severity'],
                'evidence': f"The HTTP response headers did not return a '{header}' configuration.",
                'remediation': meta['remediation']
            })
        else:
            value = normalized_headers[header_lower]
            
            # Additional structural evaluations
            if header_lower == 'content-security-policy':
                # Check for weak rules
                val_lower = value.lower()
                weaknesses = []
                if "unsafe-inline" in val_lower:
                    weaknesses.append("'unsafe-inline' scripts are permitted")
                if "unsafe-eval" in val_lower:
                    weaknesses.append("'unsafe-eval' scripting functions are enabled")
                if "default-src *" in val_lower or "script-src *" in val_lower:
                    weaknesses.append("wildcard source host permission mappings are defined")
                    
                if weaknesses:
                    logger.info(f"[+] Weak Content-Security-Policy definition at {url}!")
                    findings.append({
                        'vuln_type': 'Weak Content-Security-Policy Definition',
                        'url': url,
                        'parameter': header,
                        'severity': 'Low',
                        'evidence': f"CSP Header value: '{value}' has potential risks: {', '.join(weaknesses)}.",
                        'remediation': "Tighten CSP policies by using exact source domains, cryptographic nonces, or SHA hashes, and avoid unsafe-inline or wildcard default rules."
                    })
                    
            elif header_lower == 'strict-transport-security':
                # Check for short duration
                if 'max-age' in value:
                    try:
                        # Extract max-age value
                        parts = value.split(';')
                        max_age_part = [p for p in parts if 'max-age' in p][0]
                        max_age_val = int(max_age_part.split('=')[1].strip())
                        # If HSTS is configured for less than 6 months
                        if max_age_val < 15768000:
                            findings.append({
                                'vuln_type': 'Short HTTP Strict Transport Security Max-Age',
                                'url': url,
                                'parameter': header,
                                'severity': 'Low',
                                'evidence': f"HSTS max-age is set to '{max_age_val}' seconds (recommended is at least 15768000).",
                                'remediation': "Increase HSTS max-age directive to at least 31536000 seconds (1 year) to ensure persistent secure transit."
                            })
                    except Exception:
                        pass
                        
    return findings
