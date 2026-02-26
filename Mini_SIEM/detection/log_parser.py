import re
from datetime import datetime
from __init__ import db
from models import LogEntry

class LogParser:
    """Handles parsing of log files and storing entries in the database."""
    
    # Example log format: 2023-01-01 12:00:00 - username@192.168.1.1 - FAILED
    LOG_PATTERN = re.compile(
        r'(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) - ' 
        r'(?P<username>[^@]+)@(?P<ip_address>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}) - ' 
        r'(?P<status>SUCCESS|FAILED)'
    )
    
    def parse_log_line(self, line):
        """Parse a single log line and return a dictionary with the extracted fields."""
        match = self.LOG_PATTERN.match(line.strip())
        if not match:
            return None
            
        data = match.groupdict()
        try:
            data['timestamp'] = datetime.strptime(data['timestamp'], '%Y-%m-%d %H:%M:%S')
            return data
        except ValueError:
            return None
    
    def read_logs(self, file_path):
        """Read and parse logs from a file."""
        try:
            with open(file_path, 'r') as f:
                for line in f:
                    yield self.parse_log_line(line)
        except FileNotFoundError:
            print(f"Log file not found: {file_path}")
    
    def store_log_entry(self, log_data):
        """Store a parsed log entry in the database."""
        if not log_data:
            return None
            
        entry = LogEntry(
            username=log_data['username'],
            ip_address=log_data['ip_address'],
            status=log_data['status'],
            timestamp=log_data['timestamp']
        )
        
        db.session.add(entry)
        db.session.commit()
        return entry
    
    def process_logs(self, file_path):
        """Process all logs from a file and store them in the database."""
        for log_data in self.read_logs(file_path):
            if log_data:
                self.store_log_entry(log_data)
