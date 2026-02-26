from __init__ import db
from datetime import datetime

class LogEntry(db.Model):
    """Model for storing log entries."""
    __tablename__ = 'log_entries'
    
    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    username = db.Column(db.String(100), nullable=False)
    ip_address = db.Column(db.String(45), nullable=False)  # IPv6 length is 45 chars
    status = db.Column(db.String(10), nullable=False)  # 'SUCCESS' or 'FAILED'
    
    def __init__(self, username, ip_address, status, timestamp=None):
        self.username = username
        self.ip_address = ip_address
        self.status = status
        if timestamp:
            self.timestamp = timestamp
    
    def serialize(self):
        """Convert the model to a dictionary."""
        return {
            'id': self.id,
            'timestamp': self.timestamp.isoformat(),
            'username': self.username,
            'ip_address': self.ip_address,
            'status': self.status
        }

class Alert(db.Model):
    """Model for storing security alerts."""
    __tablename__ = 'alerts'
    
    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    alert_type = db.Column(db.String(50), nullable=False)
    description = db.Column(db.Text, nullable=False)
    severity = db.Column(db.String(20), default='medium')  # low, medium, high, critical
    security_level = db.Column(db.Integer, default=3)  # 1-5 scale (1=lowest, 5=highest)
    ip_address = db.Column(db.String(45))
    username = db.Column(db.String(100))
    status = db.Column(db.String(20), default='open')  # open, investigating, resolved, false_positive
    assigned_to = db.Column(db.String(100))
    resolution_notes = db.Column(db.Text)
    
    def __init__(self, alert_type, description, severity='medium', security_level=3, ip_address=None, username=None):
        self.alert_type = alert_type
        self.description = description
        self.severity = severity
        self.security_level = security_level
        self.ip_address = ip_address
        self.username = username
    
    def serialize(self):
        """Convert the model to a dictionary."""
        return {
            'id': self.id,
            'timestamp': self.timestamp.isoformat(),
            'alert_type': self.alert_type,
            'description': self.description,
            'severity': self.severity,
            'security_level': self.security_level,
            'ip_address': self.ip_address,
            'username': self.username,
            'status': self.status,
            'assigned_to': self.assigned_to,
            'resolution_notes': self.resolution_notes
        }
    
    def get_security_level_label(self):
        """Get human-readable security level label."""
        levels = {
            1: "Informational",
            2: "Low", 
            3: "Medium",
            4: "High",
            5: "Critical"
        }
        return levels.get(self.security_level, "Unknown")
    
    def get_security_level_color(self):
        """Get color code for security level."""
        colors = {
            1: "#10b981",  # green
            2: "#3b82f6",  # blue
            3: "#f59e0b",  # yellow
            4: "#f97316",  # orange
            5: "#ef4444"   # red
        }
        return colors.get(self.security_level, "#6b7280")
