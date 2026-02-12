# MAIN IDS APPLICATION
# Flask + MySQL + Regex

from flask import Flask, render_template, request, jsonify
import mysql.connector
import re
from datetime import datetime, timedelta
from collections import defaultdict
from config import DB_CONFIG, LOG_FILE_PATH, MAX_FAILED_LOGINS, TIME_WINDOW

app = Flask(__name__)

# Store failed login attempts in memory
failed_attempts_cache = defaultdict(list)


# DATABASE FUNCTIONS


def get_db_connection():
    """Connect to MySQL database"""
    try:
        conn = mysql.connector.connect(**DB_CONFIG)
        print("✅ Connected to MySQL database")
        return conn
    except mysql.connector.Error as e:
        print(f"❌ Database connection error: {e}")
        print("   Make sure MySQL is installed and running")
        return None

def init_database():
    """Create database tables if they don't exist"""
    conn = get_db_connection()
    if not conn:
        return
    
    cursor = conn.cursor()
    
    # Create security_events table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS security_events (
            id INT AUTO_INCREMENT PRIMARY KEY,
            timestamp DATETIME NOT NULL,
            source_ip VARCHAR(45),
            username VARCHAR(100),
            event_type VARCHAR(50),
            description TEXT,
            severity VARCHAR(20),
            status VARCHAR(20) DEFAULT 'unread',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    
    # Create alerts table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INT AUTO_INCREMENT PRIMARY KEY,
            event_id INT,
            alert_message TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (event_id) REFERENCES security_events(id)
        )
    """)
    
    conn.commit()
    cursor.close()
    conn.close()
    print("✅ Database tables created successfully")

def save_event(event_data):
    """Save detected event to MySQL"""
    conn = get_db_connection()
    if not conn:
        return None
    
    try:
        cursor = conn.cursor()
        
        # Insert event
        query = """
            INSERT INTO security_events 
            (timestamp, source_ip, username, event_type, description, severity)
            VALUES (%s, %s, %s, %s, %s, %s)
        """
        values = (
            event_data['timestamp'],
            event_data.get('source_ip'),
            event_data.get('username'),
            event_data['event_type'],
            event_data['description'],
            event_data['severity']
        )
        
        cursor.execute(query, values)
        event_id = cursor.lastrowid
        
        # Create alert for high severity
        if event_data['severity'] in ['high', 'critical']:
            cursor.execute(
                "INSERT INTO alerts (event_id, alert_message) VALUES (%s, %s)",
                (event_id, event_data['description'])
            )
        
        conn.commit()
        cursor.close()
        conn.close()
        
        print(f"✅ Event saved (ID: {event_id})")
        return event_id
        
    except mysql.connector.Error as e:
        print(f"❌ Database error: {e}")
        return None


# LOG PARSING FUNCTIONS (REGEX)


def parse_log_line(line):
    """Extract information from log line using regex patterns"""
    
    # Pattern 1: Failed password attempts
    failed_pattern = r'Failed password for .* from (\d+\.\d+\.\d+\.\d+)'
    match = re.search(failed_pattern, line)
    if match:
        return {
            'event_type': 'failed_login',
            'source_ip': match.group(1),
            'description': line.strip()
        }
    
    # Pattern 2: Invalid user attempts
    invalid_pattern = r'Invalid user (\w+) from (\d+\.\d+\.\d+\.\d+)'
    match = re.search(invalid_pattern, line)
    if match:
        return {
            'event_type': 'invalid_user',
            'username': match.group(1),
            'source_ip': match.group(2),
            'description': line.strip()
        }
    
    # Pattern 3: Successful logins
    success_pattern = r'Accepted password for (\w+) from (\d+\.\d+\.\d+\.\d+)'
    match = re.search(success_pattern, line)
    if match:
        return {
            'event_type': 'successful_login',
            'username': match.group(1),
            'source_ip': match.group(2),
            'description': line.strip()
        }
    
    return None


# DETECTION RULES


def detect_brute_force(parsed_event):
    """RULE 1: Detect multiple failed logins from same IP"""
    global failed_attempts_cache
    
    ip = parsed_event['source_ip']
    current_time = datetime.now()
    
    # Add this attempt
    failed_attempts_cache[ip].append(current_time)
    
    # Remove attempts older than 5 minutes
    cutoff = current_time - timedelta(seconds=TIME_WINDOW)
    failed_attempts_cache[ip] = [
        t for t in failed_attempts_cache[ip] 
        if t > cutoff
    ]
    
    # Check if threshold exceeded
    attempt_count = len(failed_attempts_cache[ip])
    
    if attempt_count >= MAX_FAILED_LOGINS:
        return {
            'timestamp': current_time,
            'source_ip': ip,
            'event_type': 'BRUTE FORCE ATTACK',
            'description': f'Brute force detected! {attempt_count} failed logins from {ip} in 5 minutes',
            'severity': 'high'
        }
    
    return None

def detect_invalid_user(parsed_event):
    """RULE 2: Detect invalid user attempts"""
    return {
        'timestamp': datetime.now(),
        'source_ip': parsed_event['source_ip'],
        'username': parsed_event['username'],
        'event_type': 'INVALID USER',
        'description': f'Invalid user "{parsed_event["username"]}" attempted login from {parsed_event["source_ip"]}',
        'severity': 'medium'
    }

def scan_log_file():
    """Main scanning function"""
    detected_events = []
    
    try:
        with open(LOG_FILE_PATH, 'r') as file:
            lines = file.readlines()
        
        print(f"🔍 Scanning {len(lines)} log entries...")
        
        for line in lines:
            # Parse the line
            parsed = parse_log_line(line)
            if not parsed:
                continue
            
            # Apply detection rules
            if parsed['event_type'] == 'failed_login':
                event = detect_brute_force(parsed)
                if event:
                    detected_events.append(event)
                    save_event(event)
            
            elif parsed['event_type'] == 'invalid_user':
                event = detect_invalid_user(parsed)
                detected_events.append(event)
                save_event(event)
        
        return detected_events
        
    except FileNotFoundError:
        print(f"❌ Log file not found: {LOG_FILE_PATH}")
        print("   Creating sample log file...")
        create_sample_log()
        return []
    
    except Exception as e:
        print(f"❌ Error scanning logs: {e}")
        return []

def create_sample_log():
    """Create a sample log file for testing"""
    sample_logs = [
        "Apr 8 09:23:15 server sshd[1234]: Failed password for invalid user admin from 192.168.1.100 port 54321 ssh2",
        "Apr 8 09:23:20 server sshd[1234]: Failed password for john from 192.168.1.100 port 54322 ssh2",
        "Apr 8 09:23:25 server sshd[1234]: Failed password for john from 192.168.1.100 port 54323 ssh2",
        "Apr 8 09:23:30 server sshd[1234]: Failed password for john from 192.168.1.100 port 54324 ssh2",
        "Apr 8 09:23:35 server sshd[1234]: Failed password for john from 192.168.1.100 port 54325 ssh2",
        "Apr 8 09:23:40 server sshd[1234]: Failed password for john from 192.168.1.100 port 54326 ssh2",
        "Apr 8 22:31:05 server sshd[1267]: Invalid user root from 203.0.113.5 port 56789 ssh2",
    ]
    
    import os
    os.makedirs('logs', exist_ok=True)
    
    with open(LOG_FILE_PATH, 'w') as f:
        for line in sample_logs:
            f.write(line + '\n')
    
    print("✅ Sample log file created at: logs/sample.log")


# FLASK ROUTES (WEB INTERFACE)


@app.route('/')
def dashboard():
    """Home page - Dashboard"""
    return render_template('dashboard.html')

@app.route('/alerts')
def alerts_page():
    """Alerts page"""
    return render_template('alerts.html')

@app.route('/api/scan')
def api_scan():
    """API endpoint to scan logs"""
    events = scan_log_file()
    return jsonify({
        'status': 'success',
        'events_detected': len(events),
        'events': events
    })

@app.route('/api/events')
def api_events():
    """API endpoint to get recent events"""
    conn = get_db_connection()
    if not conn:
        return jsonify([])
    
    cursor = conn.cursor(dictionary=True)
    cursor.execute("""
        SELECT * FROM security_events 
        ORDER BY timestamp DESC 
        LIMIT 20
    """)
    events = cursor.fetchall()
    cursor.close()
    conn.close()
    
    return jsonify(events)

@app.route('/api/alerts')
def api_alerts():
    """API endpoint to get recent alerts"""
    conn = get_db_connection()
    if not conn:
        return jsonify([])
    
    cursor = conn.cursor(dictionary=True)
    cursor.execute("""
        SELECT a.*, s.source_ip, s.username, s.severity 
        FROM alerts a
        JOIN security_events s ON a.event_id = s.id
        ORDER BY a.created_at DESC
        LIMIT 20
    """)
    alerts = cursor.fetchall()
    cursor.close()
    conn.close()
    
    return jsonify(alerts)

@app.route('/api/stats')
def api_stats():
    """API endpoint to get statistics"""
    conn = get_db_connection()
    if not conn:
        return jsonify({'total_events': 0, 'high_severity': 0, 'unread_alerts': 0})
    
    cursor = conn.cursor(dictionary=True)
    
    cursor.execute("SELECT COUNT(*) as count FROM security_events")
    total = cursor.fetchone()['count']
    
    cursor.execute("SELECT COUNT(*) as count FROM security_events WHERE severity = 'high'")
    high = cursor.fetchone()['count']
    
    cursor.execute("""
        SELECT COUNT(*) as count FROM alerts a
        JOIN security_events s ON a.event_id = s.id
        WHERE s.status = 'unread'
    """)
    unread = cursor.fetchone()['count']
    
    cursor.close()
    conn.close()
    
    return jsonify({
        'total_events': total,
        'high_severity': high,
        'unread_alerts': unread
    })


# START THE APPLICATION


if __name__ == '__main__':
    print("=" * 60)
    print("   LOG MONITORING & INTRUSION DETECTION SYSTEM")
    print("=" * 60)
    
    # Initialize database
    init_database()
    
    # Start Flask app
    print("🚀 Starting web server...")
    print("📊 Dashboard: http://localhost:5000")
    print(" Press Ctrl+C to stop\n")
    
    app.run(debug=True, host='0.0.0.0', port=5000)