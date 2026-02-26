import os
from datetime import timedelta

# Base directory
BASE_DIR = os.path.abspath(os.path.dirname(__file__))

# Database configuration
SQLALCHEMY_DATABASE_URI = 'sqlite:///' + os.path.join(BASE_DIR, 'database', 'siem.db')
SQLALCHEMY_TRACK_MODIFICATIONS = False

# Log file paths
AUTH_LOG = os.path.join(BASE_DIR, 'logs', 'auth.log')
ALERTS_LOG = os.path.join(BASE_DIR, 'alerts', 'alerts.log')

# Intrusion detection rules
BRUTE_FORCE_ATTEMPTS = 5  # Number of failed attempts to trigger brute force alert
BRUTE_FORCE_WINDOW = 60   # Time window in seconds
SUSPICIOUS_HOURS = (2, 4)  # Suspicious login hours (2 AM - 4 AM)

# Flask settings
SECRET_KEY = 'your-secret-key-here'
PERMANENT_SESSION_LIFETIME = timedelta(minutes=30)
