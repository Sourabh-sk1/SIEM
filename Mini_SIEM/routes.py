from flask import Blueprint, render_template, jsonify, request
from models import LogEntry, Alert, db
from detection.log_parser import LogParser
from detection.intrusion_detector import IntrusionDetector
from datetime import datetime, timedelta
import os
import config

# Create blueprint
main = Blueprint('main', __name__)

# Initialize log parser and intrusion detector
log_parser = LogParser()
intrusion_detector = IntrusionDetector()

@main.route('/')
def dashboard():
    """Render the main dashboard."""
    return render_template('dashboard.html')

@main.route('/api/logs')
def get_logs():
    """API endpoint to get recent logs."""
    limit = request.args.get('limit', 100, type=int)
    logs = LogEntry.query.order_by(LogEntry.timestamp.desc()).limit(limit).all()
    return jsonify([log.serialize() for log in logs])

@main.route('/api/alerts')
def get_alerts():
    """API endpoint to get recent alerts."""
    limit = request.args.get('limit', 50, type=int)
    alerts = Alert.query.order_by(Alert.timestamp.desc()).limit(limit).all()
    return jsonify([alert.serialize() for alert in alerts])

@main.route('/api/stats')
def get_stats():
    """API endpoint to get statistics."""
    total_logs = LogEntry.query.count()
    failed_logins = LogEntry.query.filter_by(status='FAILED').count()
    total_alerts = Alert.query.count()
    
    # Get recent activity (last 24 hours)
    one_day_ago = datetime.utcnow() - timedelta(days=1)
    recent_logs = LogEntry.query.filter(LogEntry.timestamp >= one_day_ago).count()
    recent_alerts = Alert.query.filter(Alert.timestamp >= one_day_ago).count()
    
    return jsonify({
        'total_logs': total_logs,
        'failed_logins': failed_logins,
        'total_alerts': total_alerts,
        'recent_logs': recent_logs,
        'recent_alerts': recent_alerts
    })

@main.route('/api/process-logs', methods=['POST'])
def process_logs():
    """Process logs from the log file."""
    try:
        # Process the auth log file
        log_parser.process_logs(os.path.join(config.BASE_DIR, 'logs', 'auth.log'))
        
        # Check for intrusions in recent logs
        intrusion_detector.process_recent_logs(hours=24)
        
        return jsonify({'status': 'success', 'message': 'Logs processed successfully'})
    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)}), 500

# Create a test endpoint to generate sample data (for testing only)
@main.route('/api/generate-test-data', methods=['POST'])
def generate_test_data():
    """Generate test log entries (for testing only)."""
    try:
        from faker import Faker
        import random
        from datetime import datetime, timedelta
        
        fake = Faker()
        statuses = ['SUCCESS', 'FAILED']
        
        # Generate 50 test log entries
        for _ in range(50):
            # Generate a random timestamp within the last 7 days
            days_ago = random.randint(0, 7)
            hours_ago = random.randint(0, 23)
            minutes_ago = random.randint(0, 59)
            seconds_ago = random.randint(0, 59)
            
            timestamp = datetime.utcnow() - timedelta(
                days=days_ago,
                hours=hours_ago,
                minutes=minutes_ago,
                seconds=seconds_ago
            )
            
            log_entry = LogEntry(
                username=fake.user_name(),
                ip_address=fake.ipv4(),
                status=random.choice(statuses),
                timestamp=timestamp
            )
            
            db.session.add(log_entry)
        
        db.session.commit()
        
        # Process the logs to generate alerts
        intrusion_detector.process_recent_logs(hours=24 * 7)  # Last 7 days
        
        return jsonify({
            'status': 'success',
            'message': 'Generated 50 test log entries',
            'total_logs': LogEntry.query.count(),
            'total_alerts': Alert.query.count()
        })
    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)}), 500

@main.route('/api/charts/hourly')
def get_hourly_stats():
    """API endpoint to get hourly login statistics for charts."""
    hours = request.args.get('hours', 24, type=int)
    time_threshold = datetime.utcnow() - timedelta(hours=hours)
    
    # Get hourly breakdown
    hourly_data = []
    for i in range(hours):
        hour_start = datetime.utcnow() - timedelta(hours=i+1)
        hour_end = datetime.utcnow() - timedelta(hours=i)
        
        success_count = LogEntry.query.filter(
            LogEntry.timestamp >= hour_start,
            LogEntry.timestamp < hour_end,
            LogEntry.status == 'SUCCESS'
        ).count()
        
        failed_count = LogEntry.query.filter(
            LogEntry.timestamp >= hour_start,
            LogEntry.timestamp < hour_end,
            LogEntry.status == 'FAILED'
        ).count()
        
        hour_label = hour_start.strftime('%H:00')
        hourly_data.append({
            'hour': hour_label,
            'success': success_count,
            'failed': failed_count
        })
    
    hourly_data.reverse()
    return jsonify(hourly_data)

@main.route('/api/charts/severity')
def get_severity_stats():
    """API endpoint to get alert severity distribution."""
    low_count = Alert.query.filter_by(severity='low').count()
    medium_count = Alert.query.filter_by(severity='medium').count()
    high_count = Alert.query.filter_by(severity='high').count()
    critical_count = Alert.query.filter_by(severity='critical').count()
    
    return jsonify({
        'labels': ['Low', 'Medium', 'High', 'Critical'],
        'data': [low_count, medium_count, high_count, critical_count]
    })

@main.route('/api/charts/security-levels')
def get_security_levels():
    """API endpoint to get security level distribution."""
    from sqlalchemy import func
    
    security_levels = db.session.query(
        Alert.security_level,
        func.count(Alert.id).label('count')
    ).group_by(
        Alert.security_level
    ).order_by(
        Alert.security_level
    ).all()
    
    labels = []
    data = []
    colors = []
    
    level_names = {
        1: "Informational",
        2: "Low", 
        3: "Medium",
        4: "High",
        5: "Critical"
    }
    
    level_colors = {
        1: "#10b981",  # green
        2: "#3b82f6",  # blue
        3: "#f59e0b",  # yellow
        4: "#f97316",  # orange
        5: "#ef4444"   # red
    }
    
    for level, count in security_levels:
        labels.append(level_names.get(level, f"Level {level}"))
        data.append(count)
        colors.append(level_colors.get(level, "#6b7280"))
    
    return jsonify({
        'labels': labels,
        'data': data,
        'colors': colors
    })

@main.route('/api/charts/ips')
def get_top_ips():
    """API endpoint to get top attacking IPs."""
    from sqlalchemy import func
    
    limit = request.args.get('limit', 10, type=int)
    
    # Get top IPs by alert count
    top_ips = db.session.query(
        Alert.ip_address,
        func.count(Alert.id).label('count')
    ).filter(
        Alert.ip_address.isnot(None)
    ).group_by(
        Alert.ip_address
    ).order_by(
        func.count(Alert.id).desc()
    ).limit(limit).all()
    
    return jsonify({
        'labels': [ip[0] for ip in top_ips],
        'data': [ip[1] for ip in top_ips]
    })

@main.route('/api/charts/alert-types')
def get_alert_types():
    """API endpoint to get alert types distribution."""
    from sqlalchemy import func
    
    alert_types = db.session.query(
        Alert.alert_type,
        func.count(Alert.id).label('count')
    ).group_by(
        Alert.alert_type
    ).order_by(
        func.count(Alert.id).desc()
    ).all()
    
    return jsonify({
        'labels': [at[0].replace('_', ' ') for at in alert_types],
        'data': [at[1] for at in alert_types]
    })

@main.route('/api/charts/summary')
def get_chart_summary():
    """API endpoint to get all chart data at once."""
    # Get stats
    total_logs = LogEntry.query.count()
    failed_logins = LogEntry.query.filter_by(status='FAILED').count()
    total_alerts = Alert.query.count()
    
    # Get hourly data (last 24 hours)
    hourly_data = []
    for i in range(24):
        hour_start = datetime.utcnow() - timedelta(hours=i+1)
        hour_end = datetime.utcnow() - timedelta(hours=i)
        
        success_count = LogEntry.query.filter(
            LogEntry.timestamp >= hour_start,
            LogEntry.timestamp < hour_end,
            LogEntry.status == 'SUCCESS'
        ).count()
        
        failed_count = LogEntry.query.filter(
            LogEntry.timestamp >= hour_start,
            LogEntry.timestamp < hour_end,
            LogEntry.status == 'FAILED'
        ).count()
        
        hourly_data.append({
            'hour': hour_start.strftime('%H:00'),
            'success': success_count,
            'failed': failed_count
        })
    
    hourly_data.reverse()
    
    # Get severity distribution
    low_count = Alert.query.filter_by(severity='low').count()
    medium_count = Alert.query.filter_by(severity='medium').count()
    high_count = Alert.query.filter_by(severity='high').count()
    critical_count = Alert.query.filter_by(severity='critical').count()
    
    # Get security level distribution
    from sqlalchemy import func
    security_levels = db.session.query(
        Alert.security_level,
        func.count(Alert.id).label('count')
    ).group_by(
        Alert.security_level
    ).order_by(
        Alert.security_level
    ).all()
    
    sec_labels = []
    sec_data = []
    sec_colors = []
    
    level_names = {
        1: "Informational",
        2: "Low", 
        3: "Medium",
        4: "High",
        5: "Critical"
    }
    
    level_colors = {
        1: "#10b981",  # green
        2: "#3b82f6",  # blue
        3: "#f59e0b",  # yellow
        4: "#f97316",  # orange
        5: "#ef4444"   # red
    }
    
    for level, count in security_levels:
        sec_labels.append(level_names.get(level, f"Level {level}"))
        sec_data.append(count)
        sec_colors.append(level_colors.get(level, "#6b7280"))
    
    # Get top IPs
    from sqlalchemy import func
    top_ips = db.session.query(
        Alert.ip_address,
        func.count(Alert.id).label('count')
    ).filter(
        Alert.ip_address.isnot(None)
    ).group_by(
        Alert.ip_address
    ).order_by(
        func.count(Alert.id).desc()
    ).limit(10).all()
    
    # Get alert types
    alert_types = db.session.query(
        Alert.alert_type,
        func.count(Alert.id).label('count')
    ).group_by(
        Alert.alert_type
    ).order_by(
        func.count(Alert.id).desc()
    ).all()
    
    return jsonify({
        'stats': {
            'total_logs': total_logs,
            'failed_logins': failed_logins,
            'success_logins': total_logs - failed_logins,
            'total_alerts': total_alerts,
            'recent_logs': LogEntry.query.filter(
                LogEntry.timestamp >= datetime.utcnow() - timedelta(days=1)
            ).count(),
            'recent_alerts': Alert.query.filter(
                Alert.timestamp >= datetime.utcnow() - timedelta(days=1)
            ).count()
        },
        'hourly': hourly_data,
        'severity': {
            'labels': ['Low', 'Medium', 'High', 'Critical'],
            'data': [low_count, medium_count, high_count, critical_count]
        },
        'security_levels': {
            'labels': sec_labels,
            'data': sec_data,
            'colors': sec_colors
        },
        'top_ips': {
            'labels': [ip[0] for ip in top_ips],
            'data': [ip[1] for ip in top_ips]
        },
        'alert_types': {
            'labels': [at[0].replace('_', ' ') for at in alert_types],
            'data': [at[1] for at in alert_types]
        }
    })
