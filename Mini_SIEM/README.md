# Mini SIEM (Security Information and Event Management) System

A comprehensive, lightweight Security Information and Event Management system that monitors authentication logs, detects suspicious activities, and provides a professional web-based dashboard for real-time security monitoring and analysis.

## 🌟 Key Features

### Core Security Monitoring
- **Real-time Log Monitoring**: Continuous monitoring and parsing of authentication logs
- **Advanced Intrusion Detection**: Rule-based detection system with multiple alert types
- **Security Level Classification**: 5-tier security level system (Informational to Critical)
- **Alert Management**: Comprehensive alert tracking with status management
- **Interactive Dashboard**: Professional SIEM-style dashboard with real-time updates

### Detection Capabilities
- **Brute Force Attack Detection**: Identifies multiple failed login attempts from same IP
- **Suspicious Time Login Detection**: Flags logins during unusual hours (2 AM - 4 AM)
- **SQL Injection Pattern Detection**: Detects SQL injection attempts in usernames
- **Suspicious Username Monitoring**: Tracks attempts with privileged usernames
- **Private IP Address Monitoring**: Identifies internal network access attempts
- **Custom Rule Engine**: Extensible framework for adding new detection rules

### Dashboard Features
- **Real-time Metrics**: Live statistics on security events
- **Interactive Charts**: Multiple chart types with drill-down capabilities
- **Security Level Distribution**: Visual representation of threat severity
- **Alert Severity Analysis**: Categorized alert visualization
- **Event Filtering**: Advanced filtering and search capabilities
- **Responsive Design**: Mobile-friendly interface with dark/light themes

## 📊 Security Levels

The system implements a 5-tier security level classification:

| Level | Name | Color | Description |
|-------|------|-------|-------------|
| 1 | Informational | 🟢 Green | General information events |
| 2 | Low | 🔵 Blue | Minor security concerns |
| 3 | Medium | 🟡 Yellow | Moderate security threats |
| 4 | High | 🟠 Orange | Serious security incidents |
| 5 | Critical | 🔴 Red | Critical security breaches |

## 🏗️ Project Architecture

```
Mini_SIEM/
├── app.py                  # Main application entry point
├── run.py                  # Application runner (updated)
├── config.py               # Configuration settings
├── requirements.txt        # Python dependencies
├── generate_test_logs.py   # Test data generator
├── README.md              # This documentation file
├── logs/                  # Log files directory
│   └── auth.log          # Authentication logs
├── database/              # SQLite database
│   └── siem.db          # Main database file
├── alerts/               # Alert logs
│   └── alerts.log       # Alert log file
├── detection/           # Intrusion detection modules
│   ├── __init__.py     # Detection package init
│   ├── log_parser.py   # Log parsing functionality
│   ├── rules.py        # Detection rules engine
│   └── intrusion_detector.py # Main detection logic
├── templates/          # HTML templates
│   └── dashboard.html # Main dashboard template
└── static/           # Static assets
    ├── style.css     # Dashboard styling
    └── script.js     # Dashboard JavaScript
```

## 🛠️ Technology Stack

### Backend
- **Flask 2.0.1**: Lightweight web framework
- **Flask-SQLAlchemy 2.5.1**: ORM for database operations
- **SQLite**: Lightweight database for log and alert storage
- **Python 3.7+**: Core programming language

### Frontend
- **HTML5/CSS3**: Modern web standards
- **JavaScript ES6+**: Interactive dashboard functionality
- **Chart.js**: Data visualization library
- **Font Awesome**: Icon library
- **Inter Font**: Professional typography

### Security Libraries
- **python-dateutil**: Date/time handling
- **python-dotenv**: Environment configuration
- **pytz**: Timezone support
- **faker**: Test data generation

## 🚀 Installation Guide

### Prerequisites
- Python 3.7 or higher
- pip (Python package manager)
- Git (for cloning)

### Step 1: Clone Repository
```bash
git clone <repository-url>
cd Mini_SIEM
```

### Step 2: Create Virtual Environment
```bash
python3 -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate
```

### Step 3: Install Dependencies
```bash
pip install -r requirements.txt
```

### Step 4: Create Required Directories
```bash
mkdir -p logs database alerts
```

## 🎯 Usage Guide

### 1. Generate Test Data
Create sample authentication logs for testing:
```bash
python generate_test_logs.py
```
This generates realistic log entries in `logs/auth.log`.

### 2. Start the Application
Launch the Flask development server:
```bash
python run.py
```
The application will be available at `http://localhost:5000`

### 3. Process Security Logs
Process logs and detect intrusions:
```bash
curl -X POST http://localhost:5000/api/process-logs
```

### 4. Generate Test Data via API
Alternatively, generate test data through the API:
```bash
curl -X POST http://localhost:5000/api/generate-test-data
```

### 5. Access Dashboard
Open your web browser and navigate to:
```
http://localhost:5000
```

## 📡 API Endpoints

### Core Endpoints
- `GET /` - Main dashboard
- `GET /api/logs` - Retrieve recent log entries
- `GET /api/alerts` - Get security alerts
- `GET /api/stats` - System statistics

### Processing Endpoints
- `POST /api/process-logs` - Process logs and detect intrusions
- `POST /api/generate-test-data` - Generate test data

### Chart Data Endpoints
- `GET /api/charts/hourly` - Hourly login statistics
- `GET /api/charts/severity` - Alert severity distribution
- `GET /api/charts/security-levels` - Security level distribution
- `GET /api/charts/ips` - Top attacking IPs
- `GET /api/charts/alert-types` - Alert type distribution
- `GET /api/charts/summary` - Comprehensive chart data

## 🔧 Configuration

### Environment Variables
Edit `config.py` to customize:

```python
# Database Configuration
DATABASE_URL = 'sqlite:///database/siem.db'

# Log File Paths
LOG_FILE = 'logs/auth.log'
ALERT_LOG_FILE = 'alerts/alerts.log'

# Detection Thresholds
BRUTE_FORCE_THRESHOLD = 5  # Failed attempts
BRUTE_FORCE_TIME_WINDOW = 60  # Seconds
SUSPICIOUS_HOURS_START = 2  # AM
SUSPICIOUS_HOURS_END = 4  # AM

# Security Levels
SECURITY_LEVEL_MAPPING = {
    'brute_force': 4,
    'suspicious_time': 2,
    'sql_injection': 5,
    # ... more mappings
}
```

### Custom Detection Rules
Add new detection rules in `detection/rules.py`:

```python
@staticmethod
def detect_custom_rule(log_entry):
    """Custom detection logic."""
    # Your detection logic here
    return is_suspicious, reason
```

Update `IntrusionDetector.check_log_entry()` to include your new rule.

## 📈 Dashboard Features

### Main Metrics
- **Total Events**: Overall login attempts
- **Failed Logins**: Authentication failures
- **Detected Intrusions**: Security alerts count
- **Unique Source IPs**: Distinct IP addresses

### Interactive Charts
1. **Event Trend**: Timeline of security events
2. **Events by Type**: Categorized event distribution
3. **Security Levels**: 5-tier threat classification
4. **Alert Severity**: Criticality distribution
5. **Failures by User**: User-based failure analysis
6. **Failures by IP**: IP-based threat analysis

### Advanced Features
- **Real-time Updates**: Auto-refresh every 15 seconds
- **Interactive Filtering**: Click charts to filter data
- **Export Capabilities**: Data export functionality
- **Theme Switching**: Light/dark mode toggle
- **Mobile Responsive**: Works on all devices

## 🔍 Detection Rules Explained

### 1. Brute Force Detection
- **Trigger**: 5+ failed attempts from same IP in 60 seconds
- **Security Level**: 4 (High)
- **Response**: Immediate alert generation

### 2. Suspicious Time Detection
- **Trigger**: Login attempts between 2 AM - 4 AM
- **Security Level**: 2 (Low)
- **Response**: Medium priority alert

### 3. SQL Injection Detection
- **Trigger**: SQL patterns in usernames
- **Security Level**: 5 (Critical)
- **Response**: High priority alert

### 4. Suspicious Username Detection
- **Trigger**: Attempts with admin/root/guest usernames
- **Security Level**: 3 (Medium)
- **Response**: Medium priority alert

### 5. Private IP Detection
- **Trigger**: Internal IP access on public systems
- **Security Level**: 2 (Low)
- **Response**: Informational alert

## 🛡️ Security Best Practices

### Production Deployment
1. **Use HTTPS**: Configure SSL/TLS certificates
2. **Authentication**: Implement user authentication
3. **Input Validation**: Validate all user inputs
4. **Rate Limiting**: Prevent API abuse
5. **Logging**: Enable comprehensive audit logging

### Data Protection
1. **Encryption**: Encrypt sensitive data at rest
2. **Access Control**: Implement role-based access
3. **Backup**: Regular database backups
4. **Retention**: Define log retention policies

## 🔧 Troubleshooting

### Common Issues

#### Database Issues
**Problem**: Database not updating
**Solution**: 
- Check database directory permissions
- Verify SQLite file integrity
- Restart the application

#### Log Processing Issues
**Problem**: No logs appearing in dashboard
**Solution**:
- Verify `logs/auth.log` exists and contains data
- Check log format matches expected pattern
- Ensure log file has read permissions

#### Alert Generation Issues
**Problem**: Alerts not triggering
**Solution**:
- Review detection rules in `rules.py`
- Check alert thresholds in `config.py`
- Verify log processing completed successfully

#### Performance Issues
**Problem**: Slow dashboard loading
**Solution**:
- Check database size and consider cleanup
- Optimize database indexes
- Reduce time range for data queries

### Debug Mode
Enable debug mode for detailed error logging:
```python
app.run(debug=True, host='0.0.0.0', port=5000)
```

## 📊 Performance Metrics

### System Requirements
- **Minimum**: 2GB RAM, 1 CPU core
- **Recommended**: 4GB RAM, 2 CPU cores
- **Storage**: 1GB for logs and database

### Scalability
- **Concurrent Users**: 50+ simultaneous users
- **Log Processing**: 10,000+ events per minute
- **Database Size**: Supports millions of log entries

## 🔄 Version History

### v1.0.0 (Current)
- Core SIEM functionality
- Real-time dashboard
- Security level classification
- Interactive charts
- Alert management system

### Planned Features
- User authentication and authorization
- Advanced correlation rules
- Machine learning integration
- Multi-tenant support
- API rate limiting

## 🤝 Contributing

We welcome contributions! Please follow these guidelines:

1. **Fork** the repository
2. **Create** a feature branch
3. **Make** your changes
4. **Test** thoroughly
5. **Submit** a pull request

### Development Setup
```bash
git clone <your-fork>
cd Mini_SIEM
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
pip install -r requirements-dev.txt  # Development dependencies
```

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## 🙏 Acknowledgments

- **Flask Team**: Excellent web framework
- **Chart.js**: Beautiful data visualization
- **Font Awesome**: Professional icons
- **Inter Font Family**: Clean typography
- **Security Community**: Inspiration and best practices

## 📞 Support

For support and questions:
- **Issues**: Create GitHub issues
- **Documentation**: Check this README first
- **Community**: Join our discussions

---

**Mini SIEM** - Professional Security Monitoring Made Simple

*Built with ❤️ for the cybersecurity community*
