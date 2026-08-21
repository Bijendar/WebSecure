from sqlalchemy import Column, Integer, String, Float, DateTime, ForeignKey, Text
from sqlalchemy.orm import relationship
from datetime import datetime
from app.database import Base
import json

class Scan(Base):
    __tablename__ = 'scans'
    
    id = Column(Integer, primary_key=True)
    target_url = Column(String(512), nullable=False)
    start_time = Column(DateTime, default=datetime.utcnow)
    end_time = Column(DateTime, nullable=True)
    status = Column(String(50), default='pending')  # pending, running, completed, failed
    config_json = Column(Text, nullable=True)       # Store configurations as JSON string
    
    crawled_urls = relationship('CrawledUrl', back_populates='scan', cascade='all, delete-orphan')
    vulnerabilities = relationship('Vulnerability', back_populates='scan', cascade='all, delete-orphan')
    analytics = relationship('Analytics', back_populates='scan', uselist=False, cascade='all, delete-orphan')
    
    def to_dict(self):
        return {
            'id': self.id,
            'target_url': self.target_url,
            'start_time': self.start_time.isoformat() if self.start_time else None,
            'end_time': self.end_time.isoformat() if self.end_time else None,
            'status': self.status,
            'config': json.loads(self.config_json) if self.config_json else {}
        }

class CrawledUrl(Base):
    __tablename__ = 'crawled_urls'
    
    id = Column(Integer, primary_key=True)
    scan_id = Column(Integer, ForeignKey('scans.id'), nullable=False)
    url = Column(String(1024), nullable=False)
    depth = Column(Integer, default=0)
    forms_count = Column(Integer, default=0)
    status_code = Column(Integer, nullable=True)
    
    scan = relationship('Scan', back_populates='crawled_urls')
    
    def to_dict(self):
        return {
            'id': self.id,
            'scan_id': self.scan_id,
            'url': self.url,
            'depth': self.depth,
            'forms_count': self.forms_count,
            'status_code': self.status_code
        }

class Vulnerability(Base):
    __tablename__ = 'vulnerabilities'
    
    id = Column(Integer, primary_key=True)
    scan_id = Column(Integer, ForeignKey('scans.id'), nullable=False)
    vuln_type = Column(String(100), nullable=False)   # e.g., SQLi, XSS, CSRF, Header Misconfig
    url = Column(String(1024), nullable=False)
    parameter = Column(String(256), nullable=True)
    severity = Column(String(50), nullable=False)     # Critical, High, Medium, Low, Info
    evidence = Column(Text, nullable=True)
    remediation = Column(Text, nullable=True)
    
    scan = relationship('Scan', back_populates='vulnerabilities')
    
    def to_dict(self):
        return {
            'id': self.id,
            'scan_id': self.scan_id,
            'vuln_type': self.vuln_type,
            'url': self.url,
            'parameter': self.parameter,
            'severity': self.severity,
            'evidence': self.evidence,
            'remediation': self.remediation
        }

class ScanConfig(Base):
    __tablename__ = 'scan_config'
    
    id = Column(Integer, primary_key=True)
    name = Column(String(100), unique=True, nullable=False)
    max_depth = Column(Integer, default=3)
    timeout = Column(Integer, default=10)
    excluded_paths = Column(Text, nullable=True)       # Comma-separated paths
    modules_enabled = Column(Text, nullable=True)      # JSON string representing active modules
    
    def to_dict(self):
        return {
            'id': self.id,
            'name': self.name,
            'max_depth': self.max_depth,
            'timeout': self.timeout,
            'excluded_paths': [p.strip() for p in self.excluded_paths.split(',') if p.strip()] if self.excluded_paths else [],
            'modules_enabled': json.loads(self.modules_enabled) if self.modules_enabled else {}
        }

class Analytics(Base):
    __tablename__ = 'analytics'
    
    id = Column(Integer, primary_key=True)
    scan_id = Column(Integer, ForeignKey('scans.id'), nullable=False)
    total_vulns = Column(Integer, default=0)
    critical = Column(Integer, default=0)
    high = Column(Integer, default=0)
    medium = Column(Integer, default=0)
    low = Column(Integer, default=0)
    risk_score = Column(Float, default=0.0)             # Calculated composite CVSS-based rating
    
    scan = relationship('Scan', back_populates='analytics')
    
    def to_dict(self):
        return {
            'id': self.id,
            'scan_id': self.scan_id,
            'total_vulns': self.total_vulns,
            'critical': self.critical,
            'high': self.high,
            'medium': self.medium,
            'low': self.low,
            'risk_score': self.risk_score
        }
