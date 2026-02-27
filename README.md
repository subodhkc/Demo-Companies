# HAIEC Demo Companies

Public demo data for evaluating HAIEC compliance tools.

## 📁 Repository Structure

```
Demo-Companies/
├── README.md
├── nyc-bias-audit/
│   ├── README.md
│   └── sample-hiring-data.csv
└── ai-security-scan/
    ├── README.md
    └── vulnerable-ai-app/
        ├── app.py
        ├── requirements.txt
        ├── config.py
        ├── .env.example
        └── README.md
```

## 🎯 Purpose

This repository contains realistic demo data for HAIEC's compliance tools:

1. **NYC Bias Audit Demo** - Sample hiring data with intentional bias violations
2. **AI Security Scan Demo** - Vulnerable Python AI application with security issues

## 🚀 Quick Start

### View Live Demos

- **NYC Bias Audit:** https://haiec.com/demo/nyc-bias-audit
- **AI Security Scan:** https://haiec.com/demo/ai-security-scan

### Use Demo Data

1. **NYC Bias Audit:**
   - Download `nyc-bias-audit/sample-hiring-data.csv`
   - Upload to https://haiec.com/dashboard/nyc-hiring
   - See how HAIEC detects gender and race disparities

2. **AI Security Scan:**
   - Fork `ai-security-scan/vulnerable-ai-app/`
   - Connect to https://haiec.com/dashboard/ai-security
   - See how HAIEC identifies security vulnerabilities

## 📊 Expected Results

### NYC Bias Audit
- **Total Candidates:** 523
- **Violations:** 2 major disparities
- **Gender Impact Ratio:** 0.74 (FAIL - below 0.80 threshold)
- **Race Impact Ratio:** 0.48 (FAIL - below 0.80 threshold)
- **Compliance Status:** NON-COMPLIANT

### AI Security Scan
- **Risk Score:** 78/100 (High Risk)
- **Total Findings:** 11
- **Critical:** 2 (Hardcoded API keys, AWS credentials)
- **High:** 3 (Prompt injection, PII logging, no rate limiting)
- **Medium:** 4 (Insecure dependencies)
- **Low:** 2

## ⚠️ Important Notes

- **For demonstration purposes only** - Do not use in production
- Data is synthetic and intentionally contains violations
- Vulnerable app is intentionally insecure for educational purposes
- All credentials in demo files are fake/example values

## 🔗 Links

- **HAIEC Platform:** https://haiec.com
- **NYC Bias Audit Service:** https://haiec.com/services/nyc-bias-audit
- **AI Security Scanning:** https://haiec.com/dashboard/ai-security
- **Documentation:** https://haiec.com/docs

## 📝 License

This demo data is provided for evaluation purposes. See individual folders for specific usage guidelines.

---

**Questions?** Contact us at hello@haiec.com or visit https://haiec.com
