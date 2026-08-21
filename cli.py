import click
import json
import os
import sys
from datetime import datetime

# Add app to path to run directly outside Docker
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from app.database import init_db, get_db_session
from app.models import Scan, CrawledUrl, Vulnerability, Analytics
from app.scanner.engine import scan_worker

@click.group()
def cli():
    """WebSecure: Automated Web Vulnerability Scanner & Security Analytics CLI"""
    pass

@cli.command()
@click.argument('target_url')
@click.option('--depth', default=3, help='Maximum crawling depth')
@click.option('--timeout', default=10, help='Request timeout in seconds')
@click.option('--output', default=None, help='Path to save JSON scan results file')
def scan(target_url, depth, timeout, output):
    """Launch a vulnerability scan against TARGET_URL"""
    if not target_url.startswith(('http://', 'https://')):
        click.echo("Error: Target URL must begin with http:// or https://")
        sys.exit(1)
        
    click.echo(f"Initializing WebSecure scan database...")
    init_db()
    
    db = get_db_session()
    
    click.echo(f"Creating scan session for {target_url}...")
    scan_config = {
        'max_depth': depth,
        'timeout': timeout,
        'excluded_paths': ['logout', 'signout', 'exit', 'delete_account', 'deactivate'],
        'modules_enabled': {
            'sql_injection': True,
            'xss': True,
            'csrf': True,
            'headers': True,
            'sensitive_data': True
        }
    }
    
    new_scan = Scan(
        target_url=target_url,
        status='pending',
        config_json=json.dumps(scan_config)
    )
    db.add(new_scan)
    db.commit()
    scan_id = new_scan.id
    
    click.echo(f"Starting Scan #{scan_id} against: {target_url} (depth limit: {depth})...")
    
    # Run synchronously in CLI
    scan_worker(scan_id, target_url, scan_config)
    
    # Reload scan info with a fresh session
    db = get_db_session()
    completed_scan = db.query(Scan).get(scan_id)
    
    click.echo("\n" + "=" * 50)
    click.echo(f"Scan #{scan_id} finished with status: {completed_scan.status}")
    
    crawled = db.query(CrawledUrl).filter_by(scan_id=scan_id).count()
    vulns = db.query(Vulnerability).filter_by(scan_id=scan_id).all()
    analytics = db.query(Analytics).filter_by(scan_id=scan_id).first()
    
    click.echo(f"Total crawled URLs: {crawled}")
    click.echo(f"Total vulnerabilities found: {len(vulns)}")
    
    if analytics:
        click.echo(f"Vulnerability count details: "
                   f"Critical: {analytics.critical}, "
                   f"High: {analytics.high}, "
                   f"Medium: {analytics.medium}, "
                   f"Low: {analytics.low}")
        click.echo(f"Computed Risk Score: {analytics.risk_score:.2f} / 10.0")
        
    if len(vulns) > 0:
        click.echo("\nDiscovered Vulnerabilities:")
        for v in vulns:
            click.echo(f" - [{v.severity}] {v.vuln_type} on parameter '{v.parameter or 'N/A'}' at {v.url}")
            
    # Output to file if requested
    if output:
        results = {
            "scan_id": scan_id,
            "target_url": target_url,
            "status": completed_scan.status,
            "start_time": completed_scan.start_time.isoformat() if completed_scan.start_time else None,
            "end_time": completed_scan.end_time.isoformat() if completed_scan.end_time else None,
            "risk_score": analytics.risk_score if analytics else 0.0,
            "total_crawled_urls": crawled,
            "vulnerabilities": [
                {
                    "type": v.vuln_type,
                    "url": v.url,
                    "parameter": v.parameter,
                    "severity": v.severity,
                    "evidence": v.evidence,
                    "remediation": v.remediation
                }
                for v in vulns
            ]
        }
        with open(output, 'w') as f:
            json.dump(results, f, indent=4)
        click.echo(f"\nScan report successfully exported to {output}")
        
    db.close()

if __name__ == '__main__':
    cli()
