import time
import urllib.parse
from app.scanner.utils import make_request
import logging

logger = logging.getLogger("WebSecureSQLi")

# SQL Error signatures for major database systems
SQL_ERROR_SIGNATURES = [
    # MySQL
    "you have an error in your sql syntax",
    "warning: mysql_",
    "mysql_fetch_array",
    "mysql_num_rows",
    # PostgreSQL
    "postgresql query failed",
    "pg_query",
    "pg_exec",
    "pg_fetch_array",
    # MSSQL
    "unclosed quotation mark after the character string",
    "driver][odbc sql server driver]",
    "microsoft ole db provider for sql server",
    # Oracle
    "ora-00933",
    "ora-01756",
    "oracle oci error",
    # SQLite
    "sqlite3.operationalerror",
    "sqlite.operationalerror",
    "unrecognized token:",
]

# Simple payloads to trigger database syntax/logic reactions
SQL_PAYLOADS = [
    # Basic triggers
    "'",
    "\"",
    "\\",
    "1' OR '1'='1",
    "1\" OR \"1\"=\"1",
]

def scan_parameter_for_sqli(session, url, method, param_name, current_params, current_data, timeout):
    """Scan a target parameter for SQL Injection vulnerabilities using multiple techniques"""
    vulns = []
    
    # 1. Error-Based SQLi Check
    for payload in SQL_PAYLOADS:
        # Prepare injected data
        test_params = current_params.copy() if current_params else {}
        test_data = current_data.copy() if current_data else {}
        
        if method == 'GET':
            test_params[param_name] = f"{current_params.get(param_name, '')}{payload}"
        else:
            test_data[param_name] = f"{current_data.get(param_name, '')}{payload}"
            
        response = make_request(session, url, method=method, params=test_params, data=test_data, timeout=timeout)
        if response is None:
            continue
            
        # Inspect response text for database errors
        response_text_lower = response.text.lower()
        for error_sig in SQL_ERROR_SIGNATURES:
            if error_sig in response_text_lower:
                logger.info(f"[+] SQLi Error-Based vulnerability confirmed on parameter '{param_name}' at {url}!")
                vulns.append({
                    'vuln_type': 'SQL Injection (Error-Based)',
                    'url': url,
                    'parameter': param_name,
                    'severity': 'Critical',
                    'evidence': f"Database error pattern detected: '{error_sig}' for payload '{payload}'",
                    'remediation': "Use parameterized queries/prepared statements, validate input formats, and escape input strings using SQL query builder parameters."
                })
                # Found a vulnerability, return early for this parameter
                return vulns

    # 2. Boolean-Based Blind Check
    # Evaluate a TRUE and FALSE pair of queries
    true_payload = "' OR 1=1 --"
    false_payload = "' AND 1=2 --"
    
    # Send Baseline
    base_response = make_request(session, url, method=method, params=current_params, data=current_data, timeout=timeout)
    
    if base_response is not None:
        base_len = len(base_response.text)
        
        # Send True Condition
        t_params = current_params.copy() if current_params else {}
        t_data = current_data.copy() if current_data else {}
        if method == 'GET':
            t_params[param_name] = f"{current_params.get(param_name, '')}{true_payload}"
        else:
            t_data[param_name] = f"{current_data.get(param_name, '')}{true_payload}"
        t_resp = make_request(session, url, method=method, params=t_params, data=t_data, timeout=timeout)
        
        # Send False Condition
        f_params = current_params.copy() if current_params else {}
        f_data = current_data.copy() if current_data else {}
        if method == 'GET':
            f_params[param_name] = f"{current_params.get(param_name, '')}{false_payload}"
        else:
            f_data[param_name] = f"{current_data.get(param_name, '')}{false_payload}"
        f_resp = make_request(session, url, method=method, params=f_params, data=f_data, timeout=timeout)
        
        if t_resp is not None and f_resp is not None:
            t_len = len(t_resp.text)
            f_len = len(f_resp.text)
            
            # If TRUE logic returns similar structure as original page, but FALSE condition returns smaller or different response page
            if abs(t_len - base_len) < 50 and abs(f_len - base_len) > 100:
                logger.info(f"[+] SQLi Boolean-Based vulnerability confirmed on parameter '{param_name}' at {url}!")
                vulns.append({
                    'vuln_type': 'SQL Injection (Boolean-Blind)',
                    'url': url,
                    'parameter': param_name,
                    'severity': 'High',
                    'evidence': f"Response structural changes. Baseline Len: {base_len}, True Query Len: {t_len}, False Query Len: {f_len}",
                    'remediation': "Ensure all backend queries utilize prepared statements or ORM parameters rather than concatenating user input strings directly."
                })
                return vulns

    # 3. Time-Based Blind Check
    # Payload designed to hold server response for 4 seconds
    sleep_payloads = [
        ("'; SELECT PG_SLEEP(4);--", 4),       # PostgreSQL
        ("' OR SLEEP(4) --", 4),              # MySQL
        ("'; WAITFOR DELAY '0:0:4'--", 4),    # MSSQL
        ("'; SELECT DBMS_LOCK.SLEEP(4) FROM DUAL;--", 4) # Oracle
    ]
    
    for payload, duration in sleep_payloads:
        t_params = current_params.copy() if current_params else {}
        t_data = current_data.copy() if current_data else {}
        
        if method == 'GET':
            t_params[param_name] = f"{current_params.get(param_name, '')}{payload}"
        else:
            t_data[param_name] = f"{current_data.get(param_name, '')}{payload}"
            
        start_time = time.time()
        response = make_request(session, url, method=method, params=t_params, data=t_data, timeout=timeout + duration)
        elapsed = time.time() - start_time
        
        # If response was successfully returned and server delayed response consistently with sleeping duration
        if response is not None and elapsed >= duration:
            logger.info(f"[+] SQLi Time-Based vulnerability confirmed on parameter '{param_name}' at {url}!")
            vulns.append({
                'vuln_type': 'SQL Injection (Time-Blind)',
                'url': url,
                'parameter': param_name,
                'severity': 'Critical',
                'evidence': f"Server response delayed by {elapsed:.2f} seconds when injecting sleep payload.",
                'remediation': "Use structured database interfaces (such as SQLite placeholders or SQLAlchemy dynamic parameters) and restrict database server OS-level API permissions."
            })
            return vulns
            
    return vulns

def scan_url_for_sqli(session, url, forms, timeout=10):
    """Examine URL query parameters and forms for SQLi entry points"""
    findings = []
    
    # 1. Scan query parameters in URL
    parsed_url = urllib.parse.urlparse(url)
    queries = urllib.parse.parse_qs(parsed_url.query)
    
    if queries:
        # Reconstruct base url without queries
        clean_url = urllib.parse.urlunparse((parsed_url.scheme, parsed_url.netloc, parsed_url.path, '', '', ''))
        base_params = {k: v[0] for k, v in queries.items()}
        
        for param in base_params.keys():
            logger.info(f"Scanning query parameter '{param}' on URL: {clean_url}")
            param_vulns = scan_parameter_for_sqli(session, clean_url, 'GET', param, base_params, {}, timeout)
            findings.extend(param_vulns)
            
    # 2. Scan forms linked to this page
    for form in forms:
        action_url = form['form_action']
        method = form['method']
        inputs = form['inputs']
        
        # Construct template values
        form_params = {}
        for inp in inputs:
            if inp['type'] not in ['submit', 'button', 'file']:
                form_params[inp['name']] = inp['value'] or '1'
                
        for inp in inputs:
            if inp['type'] not in ['submit', 'button', 'file']:
                param_name = inp['name']
                logger.info(f"Scanning form parameter '{param_name}' via {method} at {action_url}")
                
                if method == 'GET':
                    param_vulns = scan_parameter_for_sqli(session, action_url, 'GET', param_name, form_params, {}, timeout)
                else:
                    param_vulns = scan_parameter_for_sqli(session, action_url, 'POST', param_name, {}, form_params, timeout)
                    
                findings.extend(param_vulns)
                
    return findings
