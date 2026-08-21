import os
import json
from datetime import datetime
from flask import render_template
from app.database import get_db_session
from app.models import Scan, CrawledUrl, Vulnerability, Analytics
from config import Config

# ReportLab libraries for PDF generation
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors
from reportlab.lib.units import inch

def generate_report(scan_id, report_format):
    """Orchestrate generation of report format for scan_id. Returns (file_path, mime_type, filename)"""
    db = get_db_session()
    scan = db.query(Scan).get(scan_id)
    if not scan:
        db.close()
        return None, None, None
        
    crawled = db.query(CrawledUrl).filter_by(scan_id=scan_id).all()
    vulns = db.query(Vulnerability).filter_by(scan_id=scan_id).all()
    analytics = db.query(Analytics).filter_by(scan_id=scan_id).first()
    
    # Ensure reports output directory exists
    reports_dir = os.path.join(Config.DATA_DIR, 'reports')
    os.makedirs(reports_dir, exist_ok=True)
    
    if report_format == 'json':
        file_path = os.path.join(reports_dir, f'websecure_report_{scan_id}.json')
        report_data = {
            "report_generated_at": datetime.utcnow().isoformat(),
            "scan_id": scan.id,
            "target_url": scan.target_url,
            "status": scan.status,
            "start_time": scan.start_time.isoformat() if scan.start_time else None,
            "end_time": scan.end_time.isoformat() if scan.end_time else None,
            "summary": {
                "total_vulns": analytics.total_vulns if analytics else 0,
                "critical": analytics.critical if analytics else 0,
                "high": analytics.high if analytics else 0,
                "medium": analytics.medium if analytics else 0,
                "low": analytics.low if analytics else 0,
                "risk_score": analytics.risk_score if analytics else 0.0,
                "crawled_urls_count": len(crawled)
            },
            "vulnerabilities": [
                {
                    "vuln_type": v.vuln_type,
                    "url": v.url,
                    "parameter": v.parameter,
                    "severity": v.severity,
                    "evidence": v.evidence,
                    "remediation": v.remediation
                } for v in vulns
            ],
            "crawled_urls": [
                {
                    "url": c.url,
                    "depth": c.depth,
                    "forms_count": c.forms_count,
                    "status_code": c.status_code
                } for c in crawled
            ]
        }
        with open(file_path, 'w') as f:
            json.dump(report_data, f, indent=4)
        db.close()
        return file_path, 'application/json', f'websecure_report_{scan_id}.json'
        
    elif report_format == 'html':
        file_path = os.path.join(reports_dir, f'websecure_report_{scan_id}.html')
        # Render Jinja template directly inside Flask app context
        html_content = render_template(
            'report_template.html',
            scan=scan,
            vulnerabilities=vulns,
            crawled_urls=crawled,
            analytics=analytics
        )
        with open(file_path, 'w') as f:
            f.write(html_content)
        db.close()
        return file_path, 'text/html', f'websecure_report_{scan_id}.html'
        
    elif report_format == 'pdf':
        file_path = os.path.join(reports_dir, f'websecure_report_{scan_id}.pdf')
        
        # Build PDF using ReportLab Platypus
        doc = SimpleDocTemplate(
            file_path,
            pagesize=letter,
            rightMargin=54, leftMargin=54, topMargin=54, bottomMargin=54
        )
        
        story = []
        styles = getSampleStyleSheet()
        
        # Custom styles definition
        title_style = ParagraphStyle(
            'ReportTitle',
            parent=styles['Heading1'],
            fontName='Helvetica-Bold',
            fontSize=24,
            leading=28,
            textColor=colors.HexColor('#0f172a'),
            spaceAfter=6
        )
        subtitle_style = ParagraphStyle(
            'ReportSubtitle',
            parent=styles['Normal'],
            fontName='Helvetica',
            fontSize=10,
            textColor=colors.HexColor('#64748b'),
            spaceAfter=25
        )
        heading_style = ParagraphStyle(
            'SectionHeading',
            parent=styles['Heading2'],
            fontName='Helvetica-Bold',
            fontSize=14,
            leading=18,
            textColor=colors.HexColor('#1e293b'),
            spaceBefore=15,
            spaceAfter=10,
            keepWithNext=True
        )
        vuln_title_style = ParagraphStyle(
            'VulnHeading',
            parent=styles['Heading3'],
            fontName='Helvetica-Bold',
            fontSize=11,
            leading=14,
            textColor=colors.HexColor('#0f172a'),
            spaceBefore=10,
            spaceAfter=5,
            keepWithNext=True
        )
        body_style = ParagraphStyle(
            'ReportBody',
            parent=styles['BodyText'],
            fontName='Helvetica',
            fontSize=9.5,
            leading=14,
            textColor=colors.HexColor('#334155'),
            spaceAfter=6
        )
        code_style = ParagraphStyle(
            'ReportCode',
            parent=styles['Code'],
            fontName='Courier',
            fontSize=8,
            leading=11,
            textColor=colors.HexColor('#f8fafc'),
            spaceBefore=4,
            spaceAfter=6
        )
        
        # 1. Header block
        story.append(Paragraph("WEBSECURE SECURITY AUDIT REPORT", title_style))
        story.append(Paragraph(f"Target: {scan.target_url} | Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')} UTC", subtitle_style))
        story.append(Spacer(1, 10))
        
        # 2. Executive Metrics Summary Table
        risk_val = analytics.risk_score if analytics else 0.0
        total_v = analytics.total_vulns if analytics else 0
        crit_v = analytics.critical if analytics else 0
        high_v = analytics.high if analytics else 0
        med_v = analytics.medium if analytics else 0
        low_v = analytics.low if analytics else 0
        
        metrics_data = [
            ["Risk Score", "Total Vulnerabilities", "Crawled URL count"],
            [f"{risk_val:.1f} / 10.0", str(total_v), str(len(crawled))]
        ]
        metrics_table = Table(metrics_data, colWidths=[2.5*inch, 2.5*inch, 2.0*inch])
        metrics_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#0f172a')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 10),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 8),
            ('TOPPADDING', (0, 0), (-1, 0), 8),
            ('BACKGROUND', (0, 1), (-1, -1), colors.HexColor('#f8fafc')),
            ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#e2e8f0')),
            ('FONTNAME', (0, 1), (-1, 1), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 1), (-1, 1), 16),
            ('TEXTCOLOR', (0, 1), (0, 1), colors.HexColor('#06b6d4')),
            ('TEXTCOLOR', (1, 1), (1, 1), colors.HexColor('#f43f5e')),
            ('BOTTOMPADDING', (0, 1), (-1, 1), 12),
            ('TOPPADDING', (0, 1), (-1, 1), 12),
        ]))
        story.append(metrics_table)
        story.append(Spacer(1, 20))
        
        # 3. Assessment Metadata List
        story.append(Paragraph("Scan Metadata Summary", heading_style))
        meta_html = f"""
        <b>Target URL:</b> {scan.target_url}<br/>
        <b>Scan ID:</b> #{scan.id}<br/>
        <b>Started at:</b> {scan.start_time.strftime('%Y-%m-%d %H:%M:%S')} UTC<br/>
        <b>Ended at:</b> {scan.end_time.strftime('%Y-%m-%d %H:%M:%S') if scan.end_time else 'N/A'} UTC<br/>
        <b>Severity Counts:</b> Critical: {crit_v} | High: {high_v} | Medium: {med_v} | Low: {low_v}
        """
        story.append(Paragraph(meta_html, body_style))
        story.append(Spacer(1, 15))
        
        # 4. Threats list summary table
        story.append(Paragraph("Threat List Table", heading_style))
        threat_headers = ["Vulnerability", "Affected Endpoint URL", "Parameter", "Severity"]
        threat_rows = [threat_headers]
        
        for v in vulns:
            threat_rows.append([
                v.vuln_type,
                Paragraph(v.url, ParagraphStyle('WrapUrl', parent=body_style, fontSize=8, leading=10)),
                v.parameter if v.parameter else 'N/A',
                v.severity
            ])
            
        if len(vulns) == 0:
            threat_rows.append(["No threats discovered.", "", "", ""])
            
        threat_table = Table(threat_rows, colWidths=[2.2*inch, 2.8*inch, 1.0*inch, 1.0*inch])
        threat_table_style = [
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1e293b')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 8.5),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 6),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#cbd5e1')),
            ('ALIGN', (3, 0), (3, -1), 'CENTER'),
            ('FONTSIZE', (0, 1), (-1, -1), 8),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ]
        
        # Add background color indicators for severities
        for idx, v in enumerate(vulns, start=1):
            sev = v.severity
            bg_color = colors.HexColor('#e0f2fe') # Default info
            if sev == 'Critical': bg_color = colors.HexColor('#fee2e2')
            elif sev == 'High': bg_color = colors.HexColor('#ffedd5')
            elif sev == 'Medium': bg_color = colors.HexColor('#fef9c3')
            elif sev == 'Low': bg_color = colors.HexColor('#dbeafe')
            threat_table_style.append(('BACKGROUND', (3, idx), (3, idx), bg_color))
            
        threat_table.setStyle(TableStyle(threat_table_style))
        story.append(threat_table)
        
        # Page break before detailed view
        story.append(PageBreak())
        
        # 5. Technical Findings Detail
        story.append(Paragraph("Technical Findings & Remediation Guidance", heading_style))
        
        for idx, v in enumerate(vulns, start=1):
            story.append(Paragraph(f"{idx}. {v.vuln_type} - {v.severity} Severity", vuln_title_style))
            
            loc_text = f"<b>Affected URL:</b> {v.url}"
            if v.parameter:
                loc_text += f" | <b>Parameter:</b> {v.parameter}"
            story.append(Paragraph(loc_text, body_style))
            
            # Evidence block container with dark background
            story.append(Paragraph("<b>Evidence Proof:</b>", body_style))
            evidence_text = v.evidence if v.evidence else "No raw request logs recorded."
            # Wrap in Table with a dark background to mock pre-tag styling
            ev_table = Table([[Paragraph(evidence_text.replace('\n', '<br/>'), code_style)]], colWidths=[7.0*inch])
            ev_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#0f172a')),
                ('LEFTPADDING', (0, 0), (-1, -1), 10),
                ('RIGHTPADDING', (0, 0), (-1, -1), 10),
                ('TOPPADDING', (0, 0), (-1, -1), 8),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
                ('BOX', (0, 0), (-1, -1), 0.5, colors.HexColor('#334155'))
            ]))
            story.append(ev_table)
            
            # Remediation
            story.append(Spacer(1, 4))
            story.append(Paragraph(f"<b>Remediation Guidance:</b> {v.remediation}", body_style))
            story.append(Spacer(1, 15))
            
        # Build the document
        doc.build(story)
        db.close()
        return file_path, 'application/pdf', f'websecure_report_{scan_id}.pdf'
        
    db.close()
    return None, None, None
