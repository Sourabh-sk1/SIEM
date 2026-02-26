#!/usr/bin/env python3
"""
Mini SIEM - Main Application
This is the entry point for the Mini SIEM application.
"""
import os
import sys

# Add the current directory to the Python path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from __init__ import create_app

# Create the Flask application
app = create_app()

if __name__ == '__main__':
    # Start the Flask development server
    app.run(debug=True, host='0.0.0.0', port=8080)
