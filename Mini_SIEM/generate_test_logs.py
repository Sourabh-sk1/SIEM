#!/usr/bin/env python3
"""
Script to generate test authentication logs for the Mini SIEM system.
"""
import os
import random
import time
from datetime import datetime, timedelta
from faker import Faker

# Initialize Faker
fake = Faker()

# Configuration
LOG_FILE = os.path.join(os.path.dirname(__file__), 'logs', 'auth.log')
NUM_ENTRIES = 1000  # Number of log entries to generate
START_DATE = datetime.now() - timedelta(days=7)  # Generate logs from 7 days ago

# Common usernames (some will be targeted for attacks)
COMMON_USERS = [
    'admin', 'user', 'guest', 'test', 'administrator', 'root',
    'john.doe', 'jane.smith', 'bob.johnson', 'alice.williams'
]

# Common IP addresses (some will be used for multiple failed attempts)
COMMON_IPS = [fake.ipv4() for _ in range(10)]

# Some IPs will be used for brute force attempts
ATTACKER_IPS = [fake.ipv4() for _ in range(3)]

# Some usernames will be targeted for brute force
TARGET_USERS = ['admin', 'root', 'administrator']

def generate_log_entry(timestamp):
    """Generate a single log entry."""
    # 80% chance of a normal login, 20% chance of a suspicious one
    if random.random() < 0.8:
        # Normal login
        username = random.choice(COMMON_USERS)
        ip = random.choice(COMMON_IPS)
        status = random.choices(
            ['SUCCESS', 'FAILED'],
            weights=[0.8, 0.2],  # 80% success, 20% failure
            k=1
        )[0]
    else:
        # Suspicious login (potential attack)
        if random.random() < 0.7:  # 70% chance of brute force
            username = random.choice(TARGET_USERS)
            ip = random.choice(ATTACKER_IPS)
            status = 'FAILED'  # Brute force attempts are always failures
        else:  # 30% chance of suspicious time
            username = random.choice(COMMON_USERS)
            ip = random.choice(COMMON_IPS)
            status = random.choice(['SUCCESS', 'FAILED'])
    
    # Format: 2023-01-01 12:00:00 - username@192.168.1.1 - STATUS
    return f"{timestamp.strftime('%Y-%m-%d %H:%M:%S')} - {username}@{ip} - {status}\n"

def main():
    # Create logs directory if it doesn't exist
    os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
    
    print(f"Generating {NUM_ENTRIES} test log entries in {LOG_FILE}...")
    
    with open(LOG_FILE, 'w') as f:
        # Generate logs over the past 7 days
        for i in range(NUM_ENTRIES):
            # Distribute logs over the time period
            time_offset = (i / NUM_ENTRIES) * 7  # Spread over 7 days
            timestamp = START_DATE + timedelta(days=time_offset)
            
            # Generate the log entry
            log_entry = generate_log_entry(timestamp)
            f.write(log_entry)
            
            # Print progress
            if (i + 1) % 100 == 0:
                print(f"Generated {i + 1}/{NUM_ENTRIES} log entries...")
    
    print(f"\nSuccessfully generated {NUM_ENTRIES} test log entries in {LOG_FILE}")
    print("\nTo process these logs and generate alerts, run:")
    print("1. python3 app.py")
    print("2. In a new terminal, run: curl -X POST http://localhost:5000/api/process-logs")
    print("3. Or use the test data generator: curl -X POST http://localhost:5000/api/generate-test-data")

if __name__ == "__main__":
    main()
