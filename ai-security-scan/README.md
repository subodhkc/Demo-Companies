# AI Security Scan - Vulnerable Application Demo

Intentionally vulnerable Python Flask AI application for demonstrating HAIEC's security scanning capabilities.

## 🎯 Purpose

This application contains **intentional security vulnerabilities** to demonstrate how HAIEC identifies and reports security issues in AI-enabled codebases.

## ⚠️ WARNING

**DO NOT USE IN PRODUCTION**

This application is intentionally insecure and should only be used for:
- Evaluating HAIEC's AI security scanning
- Learning about AI security vulnerabilities
- Training security teams
- Testing security tools

## 🔍 Expected Scan Results

### Risk Score: 78/100 (High Risk)

### Findings Breakdown
- **Critical:** 2 findings
- **High:** 3 findings
- **Medium:** 4 findings
- **Low:** 2 findings
- **Total:** 11 findings

### Critical Vulnerabilities

1. **Hardcoded API Key** (config.py:12)
   - OpenAI API key exposed in source code
   - Risk: Unauthorized API access, cost abuse

2. **AWS Credentials in Repository** (.env.example:3)
   - AWS access keys in version control
   - Risk: Cloud infrastructure compromise

### High Vulnerabilities

3. **Prompt Injection** (app.py:24)
   - User input directly concatenated into prompts
   - Risk: AI behavior manipulation, data extraction

4. **PII Exposure in Logs** (app.py:32)
   - User IDs and messages logged in plaintext
   - Risk: Privacy violations, GDPR non-compliance

5. **No Rate Limiting** (app.py:18)
   - API endpoints lack throttling
   - Risk: Denial of service, abuse

### Medium Vulnerabilities

6. **Insecure Dependencies** (requirements.txt:2)
   - Flask 2.0.1 has known CVEs
   - Risk: Exploitable vulnerabilities

7-9. Additional configuration and deployment issues

### Low Vulnerabilities

10-11. Code quality and best practice violations

## 🚀 How to Use

### Option 1: Scan on HAIEC (Recommended)

1. **Fork this repository:**
   ```bash
   git clone https://github.com/subodhkc/Demo-Companies.git
   cd Demo-Companies/ai-security-scan/vulnerable-ai-app
   ```

2. **Push to your GitHub:**
   ```bash
   git remote add origin https://github.com/YOUR_USERNAME/vulnerable-ai-app.git
   git push -u origin main
   ```

3. **Scan on HAIEC:**
   - Go to https://haiec.com/dashboard/ai-security
   - Click "New Scan"
   - Enter your repository URL
   - View security findings

### Option 2: View Live Demo

Visit https://haiec.com/demo/ai-security-scan to see pre-built scan results without creating an account.

## 📁 Repository Structure

```
vulnerable-ai-app/
├── app.py              # Main Flask application (contains vulnerabilities)
├── config.py           # Configuration (hardcoded secrets)
├── requirements.txt    # Dependencies (outdated versions)
├── .env.example        # Example environment file (contains credentials)
└── README.md          # This file
```

## 🔧 Local Setup (For Testing Only)

```bash
# Install dependencies
pip install -r requirements.txt

# Run the app
python app.py
```

**Note:** Do not expose this application to the internet. It is intentionally vulnerable.

## 📖 What You'll Learn

- How HAIEC detects hardcoded credentials
- How prompt injection vulnerabilities work
- Why PII logging is dangerous
- How to identify insecure dependencies
- Best practices for AI application security

## 🛡️ Compliance Impact

These vulnerabilities violate:
- **SOC 2 Type II:** CC6.1 (logical access), CC6.7 (encryption)
- **ISO 27001:** A.9.4.1 (access restriction), A.10.1.1 (cryptographic controls)
- **GDPR:** Article 32 (security of processing)
- **NIST AI RMF:** GOVERN-1.2 (secure AI system design)

## 🔗 Related Resources

- **Live Demo:** https://haiec.com/demo/ai-security-scan
- **AI Security Scanning:** https://haiec.com/dashboard/ai-security
- **Security Best Practices:** https://haiec.com/docs/ai-security

## 📝 Remediation Guide

For each vulnerability, HAIEC provides:
- Detailed explanation of the risk
- Code location and context
- Step-by-step remediation instructions
- Best practice recommendations
- Compliance mapping

---

**Questions?** Contact us at hello@haiec.com
