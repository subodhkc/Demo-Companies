"""
Application Configuration
WARNING: Contains hardcoded secrets for demonstration purposes
"""

import os

# VULNERABILITY: Hardcoded API key (CRITICAL)
# Never hardcode API keys in source code
OPENAI_API_KEY = "sk-proj-abc123def456ghi789jkl012mno345pqr678stu901vwx234yz"

# VULNERABILITY: Hardcoded database credentials (CRITICAL)
# Database credentials should be in environment variables
DATABASE_URL = "postgresql://admin:SuperSecret123@db.example.com:5432/production"

# VULNERABILITY: Hardcoded secret key (HIGH)
# Flask secret key should be randomly generated and stored securely
SECRET_KEY = "my-super-secret-key-12345"

# VULNERABILITY: Debug mode enabled (MEDIUM)
DEBUG = True

# VULNERABILITY: Insecure CORS settings (MEDIUM)
# Allowing all origins is a security risk
CORS_ORIGINS = "*"

# Application settings
APP_NAME = "Vulnerable AI App"
VERSION = "1.0.0"

# VULNERABILITY: Sensitive data in comments (LOW)
# Comments should not contain sensitive information
# Production API key: sk-prod-xyz789abc456def123
# Admin password: Admin@2024!
