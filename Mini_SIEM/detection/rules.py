from datetime import datetime, timedelta
from __init__ import db
from models import LogEntry, Alert

class DetectionRules:
    """Class containing methods for detecting suspicious activities."""
    
    @staticmethod
    def get_security_level_for_alert(alert_type, severity_factor=1):
        """
        Calculate security level based on alert type and severity factors.
        
        Args:
            alert_type (str): Type of alert
            severity_factor (int): Additional severity multiplier
            
        Returns:
            int: Security level (1-5)
        """
        base_levels = {
            'brute_force': 4,
            'suspicious_time': 2,
            'sql_injection': 5,
            'suspicious_username': 3,
            'private_ip_login': 2,
            'multiple_failed_logins': 3,
            'unusual_activity': 2,
            'privilege_escalation': 5,
            'data_exfiltration': 5,
            'malware_detected': 5
        }
        
        base_level = base_levels.get(alert_type, 2)
        calculated_level = min(5, max(1, base_level + severity_factor - 1))
        
        return calculated_level
    
    @staticmethod
    def detect_brute_force(ip_address, time_window=60, max_attempts=5):
        """
        Detect brute force login attempts from a single IP address.
        
        Args:
            ip_address (str): The IP address to check
            time_window (int): Time window in seconds
            max_attempts (int): Maximum allowed failed attempts
            
        Returns:
            tuple: (is_brute_force, attempts_count)
        """
        time_threshold = datetime.utcnow() - timedelta(seconds=time_window)
        
        # Count failed login attempts from this IP within the time window
        attempts = LogEntry.query.filter(
            LogEntry.ip_address == ip_address,
            LogEntry.status == 'FAILED',
            LogEntry.timestamp >= time_threshold
        ).count()
        
        return attempts >= max_attempts, attempts
    
    @staticmethod
    def detect_suspicious_time(entry):
        """
        Detect login attempts during suspicious hours (2 AM - 4 AM).
        
        Args:
            entry (LogEntry): The log entry to check
            
        Returns:
            bool: True if the login attempt is during suspicious hours
        """
        if not entry or not entry.timestamp:
            return False
            
        hour = entry.timestamp.hour
        return 2 <= hour < 4
    
    @staticmethod
    def detect_common_attack_patterns(username, ip_address):
        """
        Detect common attack patterns in usernames or IP addresses.
        
        Args:
            username (str): The username to check
            ip_address (str): The IP address to check
            
        Returns:
            tuple: (is_suspicious, reason)
        """
        # Check for SQL injection patterns in username
        sql_injection_patterns = [
            "'", '"', '--', '/*', '*/', 'xp_', ';', 'UNION', 'SELECT',
            'INSERT', 'UPDATE', 'DELETE', 'DROP', 'EXEC', 'OR 1=1'
        ]
        
        for pattern in sql_injection_patterns:
            if pattern.lower() in username.lower():
                return True, f"SQL injection pattern detected in username: {pattern}"
        
        # Check for suspicious usernames
        suspicious_usernames = ['admin', 'root', 'administrator', 'test', 'guest']
        if username.lower() in suspicious_usernames:
            return True, f"Suspicious username: {username}"
        
        # Check for private/internal IP addresses (if this is a public-facing system)
        private_ip_ranges = [
            '10.', '192.168.', '172.16.', '172.17.', '172.18.', '172.19.',
            '172.20.', '172.21.', '172.22.', '172.23.', '172.24.', '172.25.',
            '172.26.', '172.27.', '172.28.', '172.29.', '172.30.', '172.31.'
        ]
        
        if any(ip_address.startswith(prefix) for prefix in private_ip_ranges):
            return True, f"Login attempt from private IP: {ip_address}"
            
        return False, None
