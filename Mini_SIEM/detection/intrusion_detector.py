from datetime import datetime, timedelta
from __init__ import db
from models import Alert, LogEntry
from detection import rules
import config

class IntrusionDetector:
    """Main class for detecting and handling security events."""
    
    def __init__(self):
        self.rules = rules.DetectionRules()
    
    def check_log_entry(self, log_entry):
        """
        Check a single log entry for suspicious activities.
        
        Args:
            log_entry (LogEntry): The log entry to check
        """
        if not log_entry:
            return
        
        # Check for brute force attempts
        is_brute_force, attempts = self.rules.detect_brute_force(
            log_entry.ip_address
        )
        
        if is_brute_force:
            # Calculate severity factor based on number of attempts
            severity_factor = min(3, max(1, attempts // 5))
            security_level = self.rules.get_security_level_for_alert('brute_force', severity_factor)
            
            self.create_alert(
                alert_type='BRUTE_FORCE',
                description=f'Multiple failed login attempts ({attempts}) from {log_entry.ip_address}',
                severity='high' if attempts > 10 else 'medium',
                security_level=security_level,
                ip_address=log_entry.ip_address,
                username=log_entry.username
            )
        
        # Check for suspicious login times
        if self.rules.detect_suspicious_time(log_entry):
            security_level = self.rules.get_security_level_for_alert('suspicious_time')
            
            self.create_alert(
                alert_type='SUSPICIOUS_TIME',
                description=f'Login attempt during suspicious hours (2 AM - 4 AM) from {log_entry.ip_address}',
                severity='medium',
                security_level=security_level,
                ip_address=log_entry.ip_address,
                username=log_entry.username
            )
        
        # Check for common attack patterns
        is_suspicious, reason = self.rules.detect_common_attack_patterns(
            log_entry.username, log_entry.ip_address
        )
        
        if is_suspicious:
            # Determine alert type and security level based on reason
            if 'SQL injection' in reason:
                alert_type = 'SQL_INJECTION'
                security_level = self.rules.get_security_level_for_alert('sql_injection')
                severity = 'critical'
            elif 'Suspicious username' in reason:
                alert_type = 'SUSPICIOUS_USERNAME'
                security_level = self.rules.get_security_level_for_alert('suspicious_username')
                severity = 'medium'
            elif 'private IP' in reason:
                alert_type = 'PRIVATE_IP_LOGIN'
                security_level = self.rules.get_security_level_for_alert('private_ip_login')
                severity = 'low'
            else:
                alert_type = 'SUSPICIOUS_PATTERN'
                security_level = self.rules.get_security_level_for_alert('unusual_activity')
                severity = 'medium'
            
            self.create_alert(
                alert_type=alert_type,
                description=reason,
                severity=severity,
                security_level=security_level,
                ip_address=log_entry.ip_address,
                username=log_entry.username
            )
    
    def create_alert(self, alert_type, description, severity='medium', security_level=3, ip_address=None, username=None):
        """
        Create a new security alert.
        
        Args:
            alert_type (str): Type of alert (e.g., 'BRUTE_FORCE', 'SUSPICIOUS_TIME')
            description (str): Detailed description of alert
            severity (str): Severity level ('low', 'medium', 'high', 'critical')
            security_level (int): Security level (1-5 scale)
            ip_address (str, optional): Associated IP address
            username (str, optional): Associated username
        """
        alert = Alert(
            alert_type=alert_type,
            description=description,
            severity=severity,
            security_level=security_level,
            ip_address=ip_address,
            username=username
        )
        
        db.session.add(alert)
        db.session.commit()
        
        # Log the alert to file
        self.log_alert(alert)
    
    def log_alert(self, alert):
        """Log an alert to the alerts log file."""
        import os
        
        log_entry = (
            f"[{alert.timestamp}] [{alert.severity.upper()}] [L{alert.security_level}] {alert.alert_type}: {alert.description}\n"
        )
        
        alerts_log = os.path.join(config.BASE_DIR, 'alerts', 'alerts.log')
        
        try:
            with open(alerts_log, 'a') as f:
                f.write(log_entry)
        except IOError as e:
            print(f"Error writing to alerts log: {e}")
    
    def process_recent_logs(self, hours=24):
        """Process recent logs from the database for intrusion detection."""
        time_threshold = datetime.utcnow() - timedelta(hours=hours)
        recent_logs = LogEntry.query.filter(
            LogEntry.timestamp >= time_threshold
        ).all()
        
        for log_entry in recent_logs:
            self.check_log_entry(log_entry)

