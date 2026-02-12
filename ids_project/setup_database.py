
# DATABASE SETUP SCRIPT

import mysql.connector
from mysql.connector import Error

print("=" * 60)
print("   DATABASE SETUP FOR IDS SYSTEM")
print("=" * 60)
print()

# Database configuration
db_config = {
    'host': 'localhost',
    'user': 'root',
    'password': 'password123'  # Change this to your MySQL password
}

try:
    # Connect to MySQL
    print("🔌 Connecting to MySQL...")
    connection = mysql.connector.connect(**db_config)
    cursor = connection.cursor()
    print("✅ Connected to MySQL successfully!")
    
    # Create database
    print("\n📁 Creating database 'ids_monitoring'...")
    cursor.execute("CREATE DATABASE IF NOT EXISTS ids_monitoring")
    print("✅ Database created successfully!")
    
    # Switch to the database
    cursor.execute("USE ids_monitoring")
    
    # Create security_events table
    print("\n📊 Creating security_events table...")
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
    print("✅ security_events table created!")
    
    # Create alerts table
    print("\n📊 Creating alerts table...")
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INT AUTO_INCREMENT PRIMARY KEY,
            event_id INT,
            alert_message TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (event_id) REFERENCES security_events(id)
        )
    """)
    print("✅ alerts table created!")
    
    # Insert a test event
    print("\n🧪 Adding test event...")
    cursor.execute("""
        INSERT INTO security_events 
        (timestamp, source_ip, username, event_type, description, severity)
        VALUES (NOW(), '192.168.1.100', 'admin', 'test_event', 
                'This is a test event to verify database is working', 'low')
    """)
    
    connection.commit()
    print("✅ Test event added!")
    
    print("\n" + "=" * 60)
    print("🎉 DATABASE SETUP COMPLETE!")
    print("=" * 60)
    print("\n📝 Database Name: ids_monitoring")
    print("📝 Tables created: security_events, alerts")
    print("\n🚀 You can now run: python app.py")
    
except Error as e:
    print(f"\n❌ ERROR: {e}")
    print("\n💡 Troubleshooting:")
    print("   1. Make sure MySQL is installed")
    print("   2. Make sure MySQL is running")
    print("   3. Check your password in config.py")
    print("   4. Try password: root or leave blank")
    
finally:
    if 'connection' in locals() and connection.is_connected():
        cursor.close()
        connection.close()
        print("\n🔌 Database connection closed.")