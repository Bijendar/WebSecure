from flask import Blueprint, jsonify, request, render_template, send_file, make_response
from app.database import get_db_session
from app.models import Scan, CrawledUrl, Vulnerability, Analytics, ScanConfig
from app.scanner.engine import scan_worker
from app.reporting.generator import generate_report
import json
import threading
from datetime import datetime

main_bp = Blueprint('main', __name__)

@main_bp.route('/')
def index():
    """Render the dashboard UI"""
    return render_template('index.html')

@main_bp.route('/api/scans', methods=['GET'])
def get_scans():
    """List all scan sessions"""
    db = get_db_session()
    scans = db.query(Scan).order_by(Scan.start_time.desc()).all()
    results = []
    for s in scans:
        scan_dict = s.to_dict()
        # Attach analytics summary if complete
        analytics = db.query(Analytics).filter_by(scan_id=s.id).first()
        scan_dict['analytics'] = analytics.to_dict() if analytics else None
        results.append(scan_dict)
    return jsonify(results)

@main_bp.route('/api/scan/start', methods=['POST'])
def start_scan():
    """Launch a new scan asynchronously"""
    data = request.get_json() or {}
    target_url = data.get('target_url')
    
    if not target_url:
        return jsonify({'error': 'Target URL is required'}), 400
        
    if not target_url.startswith(('http://', 'https://')):
        return jsonify({'error': 'URL must start with http:// or https://'}), 400
        
    max_depth = int(data.get('max_depth', 3))
    timeout = int(data.get('timeout', 10))
    excluded = data.get('excluded_paths', [])
    modules = data.get('modules_enabled', {
        'sql_injection': True,
        'xss': True,
        'csrf': True,
        'headers': True,
        'sensitive_data': True
    })
    
    scan_config = {
        'max_depth': max_depth,
        'timeout': timeout,
        'excluded_paths': excluded,
        'modules_enabled': modules
    }
    
    db = get_db_session()
    
    # Create scan record
    new_scan = Scan(
        target_url=target_url,
        status='pending',
        config_json=json.dumps(scan_config)
    )
    db.add(new_scan)
    db.commit()
    scan_id = new_scan.id
    
    # Run scan worker in background thread
    thread = threading.Thread(
        target=scan_worker, 
        args=(scan_id, target_url, scan_config)
    )
    thread.daemon = True
    thread.start()
    
    return jsonify({
        'scan_id': scan_id,
        'status': 'pending',
        'message': 'Scan successfully scheduled in background.'
    })

@main_bp.route('/api/scan/status/<int:scan_id>', methods=['GET'])
def get_scan_status(scan_id):
    """Retrieve detailed scan progress status"""
    db = get_db_session()
    scan = db.query(Scan).get(scan_id)
    if not scan:
        return jsonify({'error': 'Scan not found'}), 404
        
    crawled_count = db.query(CrawledUrl).filter_by(scan_id=scan_id).count()
    vulns_count = db.query(Vulnerability).filter_by(scan_id=scan_id).count()
    analytics = db.query(Analytics).filter_by(scan_id=scan_id).first()
    
    response = {
        'id': scan.id,
        'target_url': scan.target_url,
        'status': scan.status,
        'start_time': scan.start_time.isoformat() if scan.start_time else None,
        'end_time': scan.end_time.isoformat() if scan.end_time else None,
        'urls_crawled_count': crawled_count,
        'vulnerabilities_found_count': vulns_count,
        'risk_score': analytics.risk_score if analytics else 0.0
    }
    
    return jsonify(response)

@main_bp.route('/api/scan/results/<int:scan_id>', methods=['GET'])
def get_scan_results(scan_id):
    """Fetch discovered vulnerabilities for a scan"""
    db = get_db_session()
    vulns = db.query(Vulnerability).filter_by(scan_id=scan_id).order_by(
        # Custom sorting logic: Critical -> High -> Medium -> Low -> Info
        Vulnerability.severity == 'Critical',
        Vulnerability.severity == 'High',
        Vulnerability.severity == 'Medium',
        Vulnerability.severity == 'Low',
        Vulnerability.severity == 'Info'
    ).all()
    
    crawled = db.query(CrawledUrl).filter_by(scan_id=scan_id).all()
    
    results = [v.to_dict() for v in vulns]
    crawled_urls = [c.to_dict() for c in crawled]
    
    return jsonify({
        'vulnerabilities': results,
        'crawled_urls': crawled_urls
    })

@main_bp.route('/api/analytics', methods=['GET'])
def get_global_analytics():
    """Retrieve historical trends and vulnerability counts across all scans"""
    db = get_db_session()
    
    scans = db.query(Scan).filter_by(status='completed').order_by(Scan.id.asc()).all()
    
    # Trends over time
    history_trends = []
    total_critical = 0
    total_high = 0
    total_medium = 0
    total_low = 0
    
    vuln_types_freq = {}
    
    for s in scans:
        analytics = db.query(Analytics).filter_by(scan_id=s.id).first()
        if not analytics:
            continue
            
        history_trends.append({
            'scan_id': s.id,
            'target_url': s.target_url,
            'date': s.start_time.strftime('%Y-%m-%d %H:%M'),
            'risk_score': analytics.risk_score,
            'vulns_count': analytics.total_vulns
        })
        
        total_critical += analytics.critical
        total_high += analytics.high
        total_medium += analytics.medium
        total_low += analytics.low
        
    # Get vulnerability distribution counts
    all_vulns = db.query(Vulnerability.vuln_type).all()
    for v in all_vulns:
        vtype = v[0]
        vuln_types_freq[vtype] = vuln_types_freq.get(vtype, 0) + 1
        
    response = {
        'total_scans': db.query(Scan).count(),
        'severity_distribution': {
            'critical': total_critical,
            'high': total_high,
            'medium': total_medium,
            'low': total_low
        },
        'vuln_types_frequency': vuln_types_freq,
        'scan_history': history_trends[-10:] # Limit to last 10 scans
    }
    
    return jsonify(response)

@main_bp.route('/api/scan/<int:scan_id>/report/<string:report_format>', methods=['GET'])
def download_scan_report(scan_id, report_format):
    """Compile and download scan report (HTML, PDF, JSON)"""
    file_path, mime_type, filename = generate_report(scan_id, report_format)
    
    if not file_path:
        return jsonify({'error': 'Could not generate report'}), 500
        
    try:
        return send_file(
            file_path,
            mimetype=mime_type,
            as_attachment=True,
            download_name=filename
        )
    except Exception as e:
        return jsonify({'error': f'Download failed: {str(e)}'}), 500
