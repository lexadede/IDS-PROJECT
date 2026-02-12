
LOG MONITORING AND INTRUSION DETECTION SYSTEM

Name: Alexis Adede
ID: 666737
Course: APT3065
Date: Spring 2026


SETUP INSTRUCTIONS (FOLLOW IN ORDER)


STEP 1: Install Python


Run the Application
----------------------------
1. Open Command Prompt in project folder
2. Run: python app.py
3. Open browser and go to: http://localhost:5000


PROJECT STRUCTURE


ids_project/
│
├── app.py                 # Main application
├── config.py             # Configuration settings
├── setup_database.py     # Database setup script
├── requirements.txt      # Package dependencies
├── README.txt           # This file
│
├── logs/
│   └── sample.log       # Log file to monitor
│
└── templates/
    ├── dashboard.html   # Dashboard page
    └── alerts.html      # Alerts page


FEATURES IMPLEMENTED


✓ Log file parsing using Regular Expressions
✓ Rule-based intrusion detection
  - Brute force attacks (5+ failed logins in 5 min)
  - Invalid user attempts
✓ MySQL database storage
✓ Flask web dashboard
✓ Real-time alert generation
✓ Security reports


TROUBLESHOOTING

PROBLEM: Can't connect to MySQL
SOLUTION: 
1. Check if MySQL is running
2. Verify password in config.py
3. Run setup_database.py again

PROBLEM: No events showing
SOLUTION:
1. Click "Scan Logs Now" button
2. Check if sample.log exists in logs folder
3. Check database connection


