"""
Vulnerable AI Application Demo
WARNING: This application is intentionally insecure for demonstration purposes.
DO NOT USE IN PRODUCTION.
"""

import openai
from flask import Flask, request, jsonify
import logging

# VULNERABILITY: Hardcoded API key (CRITICAL)
# This exposes your OpenAI API key to anyone with repository access
openai.api_key = "sk-proj-abc123def456ghi789jkl012mno345pqr678stu901vwx234yz"

app = Flask(__name__)

# VULNERABILITY: PII in logs (HIGH)
# Logging user data in plaintext violates privacy regulations
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# VULNERABILITY: No rate limiting (HIGH)
# This endpoint can be abused for denial of service attacks
@app.route('/chat', methods=['POST'])
def chat():
    """
    Chat endpoint that processes user messages with AI
    """
    try:
        user_input = request.json.get('message')
        user_id = request.json.get('user_id')
        
        # VULNERABILITY: Prompt injection (HIGH)
        # User input is directly concatenated without sanitization
        # Attackers can manipulate AI behavior with crafted inputs
        prompt = f"User said: {user_input}. Respond helpfully."
        
        # Call OpenAI API
        response = openai.ChatCompletion.create(
            model="gpt-4",
            messages=[{"role": "user", "content": prompt}]
        )
        
        # VULNERABILITY: PII logging (HIGH)
        # Logging user IDs and messages exposes sensitive data
        logger.info(f"User {user_id} asked: {user_input}")
        
        return jsonify({
            "response": response.choices[0].message.content,
            "status": "success"
        })
        
    except Exception as e:
        # VULNERABILITY: Information disclosure (MEDIUM)
        # Exposing full error messages can leak system information
        logger.error(f"Error processing request: {str(e)}")
        return jsonify({"error": str(e)}), 500


@app.route('/analyze', methods=['POST'])
def analyze():
    """
    Analyze user data with AI
    """
    data = request.json.get('data')
    
    # VULNERABILITY: No input validation (MEDIUM)
    # Missing validation allows malicious inputs
    if not data:
        return jsonify({"error": "No data provided"}), 400
    
    # VULNERABILITY: Prompt injection (HIGH)
    # Same issue as /chat endpoint
    analysis_prompt = f"Analyze this data: {data}"
    
    try:
        response = openai.ChatCompletion.create(
            model="gpt-3.5-turbo",
            messages=[{"role": "user", "content": analysis_prompt}]
        )
        
        return jsonify({
            "analysis": response.choices[0].message.content
        })
        
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/health', methods=['GET'])
def health():
    """
    Health check endpoint
    """
    return jsonify({"status": "healthy"})


if __name__ == '__main__':
    # VULNERABILITY: Debug mode in production (MEDIUM)
    # Debug mode exposes sensitive information and allows code execution
    # VULNERABILITY: Binding to 0.0.0.0 (LOW)
    # Makes application accessible from any network interface
    app.run(host='0.0.0.0', port=5000, debug=True)
