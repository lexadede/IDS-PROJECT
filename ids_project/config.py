
# CONFIGURATION SETTINGS


# MySQL Database Settings
DB_CONFIG = {
    'host': 'localhost',
    'user': 'root',              
    'password': 'password123',   
    'database': 'ids_monitoring'
}

# Log file to monitor
LOG_FILE_PATH = 'logs/sample.log'

# Detection Rules
MAX_FAILED_LOGINS = 5    # Alert after 5 failed attempts
TIME_WINDOW = 300        # 5 minutes 