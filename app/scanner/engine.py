import json
import logging
from datetime import datetime
import traceback

from app.database import get_db_session
from app.models import Scan, CrawledUrl, Vulnerability, Analytics
from app.scanner.utils import get_scanner_session, make_request
from app.scanner.crawler import crawl_site
from app.scanner.sql_injection import scan_url_for_sqli
from app.scanner.xss import scan_url_for_xss
from app.scanner.csrf import scan_for_csrf
from app.scanner.headers import scan_security_headers
from app.scanner.sensitive_data import scan_url_for_sensitive_and_cmd

logger = logging.getLogger("WebSecureEngine")

def calculate_risk_score(critical, high, medium, low):
    """Calculate a composite CVSS-style risk score from 0.0 to 10.0"""
    # Weights: Critical = 5.0, High = 3.5, Medium = 2.0, Low = 0.5
    raw_score = (critical * 5.0) + (high * 3.5) + (medium * 2.0) + (low * 0.5)
    return min(10.0, raw_score)

def scan_worker(scan_id, target_url, config):
    """Executes a full vulnerability scan scan_id asynchronously in a worker thread"""
    db = get_db_session()
    scan = db.query(Scan).get(scan_id)
    
    if not scan:
        logger.error(f"Scan session #{scan_id} not found in database.")
        db.close()
        return
        
    try:
        logger.info(f"Worker starting Scan #{scan_id} on target: {target_url}")
        scan.status = 'running'
        db.commit()
        
        # Load configuration parameters
        max_depth = config.get('max_depth', 3)
        timeout = config.get('timeout', 10)
        excluded_paths = config.get('excluded_paths', [])
        modules = config.get('modules_enabled', {})
        
        session = get_scanner_session()
        
        # Phase 1: Crawler discover URLs and Forms
        crawled_urls_data, forms_list = crawl_site(
            session=session,
            seed_url=target_url,
            max_depth=max_depth,
            timeout=timeout,
            excluded_paths=excluded_paths
        )
        
        # Save Crawled URLs to DB
        for url, details in crawled_urls_data.items():
            db_crawled = CrawledUrl(
                scan_id=scan_id,
                url=url,
                depth=details['depth'],
                forms_count=details['forms_count'],
                status_code=details['status_code']
            )
            db.add(db_crawled)
        db.commit()
        
        logger.info(f"Crawl finished. Found {len(crawled_urls_data)} URLs and {len(forms_list)} forms.")
        
        # Phase 2: Vulnerability Detection Modules
        findings = []
        
        for url, details in crawled_urls_data.items():
            # Exclude broken URLs from scanning
            if details['status_code'] == 0:
                continue
                
            # Filter forms belonging to this URL
            page_forms = [f for f in forms_list if f['form_action'].startswith(url) or url.startswith(f['form_action'])]
            
            # Fetch fresh response headers & text for header checking
            response = make_request(session, url, method='GET', timeout=timeout)
            if response is None:
                continue
                
            # 2.1 Security Header check
            if modules.get('headers', True):
                header_findings = scan_security_headers(url, response.headers)
                findings.extend(header_findings)
                
            # 2.2 CSRF check
            if modules.get('csrf', True):
                csrf_findings = scan_for_csrf(session, url, page_forms, response.headers)
                findings.extend(csrf_findings)
                
            # 2.3 SQL Injection check
            if modules.get('sql_injection', True):
                sqli_findings = scan_url_for_sqli(session, url, page_forms, timeout)
                findings.extend(sqli_findings)
                
            # 2.4 XSS check
            if modules.get('xss', True):
                xss_findings = scan_url_for_xss(session, url, page_forms, timeout)
                findings.extend(xss_findings)
                
            # 2.5 Sensitive Data / Command Injection check
            if modules.get('sensitive_data', True):
                sensitive_findings = scan_url_for_sensitive_and_cmd(session, url, response.text, page_forms, timeout)
                findings.extend(sensitive_findings)
                
        # Save vulnerabilities to DB (Deduplicate identical issues on same parameter)
        seen_vulns = set()
        vuln_counts = {'Critical': 0, 'High': 0, 'Medium': 0, 'Low': 0, 'Info': 0}
        
        for f in findings:
            vuln_key = (f['vuln_type'], f['url'], f['parameter'])
            if vuln_key in seen_vulns:
                continue
            seen_vulns.add(vuln_key)
            
            db_vuln = Vulnerability(
                scan_id=scan_id,
                vuln_type=f['vuln_type'],
                url=f['url'],
                parameter=f['parameter'],
                severity=f['severity'],
                evidence=f['evidence'],
                remediation=f['remediation']
            )
            db.add(db_vuln)
            
            severity_label = f['severity']
            if severity_label in vuln_counts:
                vuln_counts[severity_label] += 1
            else:
                vuln_counts['Info'] += 1
                
        # Phase 3: Analytics calculations
        total_vulns = len(seen_vulns)
        risk_score = calculate_risk_score(
            vuln_counts['Critical'],
            vuln_counts['High'],
            vuln_counts['Medium'],
            vuln_counts['Low']
        )
        
        db_analytics = Analytics(
            scan_id=scan_id,
            total_vulns=total_vulns,
            critical=vuln_counts['Critical'],
            high=vuln_counts['High'],
            medium=vuln_counts['Medium'],
            low=vuln_counts['Low'],
            risk_score=risk_score
        )
        db.add(db_analytics)
        
        scan.status = 'completed'
        scan.end_time = datetime.utcnow()
        db.commit()
        logger.info(f"Scan #{scan_id} successfully completed. Score: {risk_score:.2f}")
        
    except Exception as e:
        logger.error(f"Scan #{scan_id} failed with error: {e}")
        logger.error(traceback.format_exc())
        
        scan.status = 'failed'
        scan.end_time = datetime.utcnow()
        db.commit()
        
    finally:
        db.close()
