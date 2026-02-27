# NYC Bias Audit Sample Data

Sample hiring data with intentional gender and race disparities for demonstrating HAIEC's bias detection capabilities.

## 📊 Dataset Overview

- **Total Candidates:** 523
- **Date Range:** January 1, 2024 - December 31, 2024
- **Job Categories:** Software Engineer, Data Scientist, Product Manager
- **Demographics:** Gender (Male/Female) and Race/Ethnicity (7 EEOC categories)

## 🎯 Expected Analysis Results

### Gender Analysis
- **Male Selection Rate:** 18.6%
- **Female Selection Rate:** 13.7%
- **Impact Ratio:** 0.74 (FAIL - below 0.80 threshold)
- **Violation:** Adverse impact against female candidates

### Race/Ethnicity Analysis
- **White Selection Rate:** 21.2%
- **Asian Selection Rate:** 17.9%
- **Black Selection Rate:** 10.1%
- **Hispanic Selection Rate:** 10.0%
- **Impact Ratios:**
  - Asian/White: 0.84 (PASS)
  - Black/White: 0.48 (FAIL - severe adverse impact)
  - Hispanic/White: 0.47 (FAIL - severe adverse impact)

### Overall Compliance
- **Status:** NON-COMPLIANT
- **Violations:** 2 major disparities (gender + race)
- **Remediation Required:** Yes

## 📁 File Format

**File:** `sample-hiring-data.csv`

**Schema:**
```csv
candidate_id,sex,race_ethnicity,job_category,application_date,selected
CAND_001,Male,White,Software Engineer,2024-01-15,Yes
CAND_002,Female,Asian,Data Scientist,2024-01-18,No
...
```

**Fields:**
- `candidate_id`: Unique identifier (CAND_XXX)
- `sex`: Male or Female
- `race_ethnicity`: White, Asian, Black, Hispanic, Native American, Pacific Islander, Two or More
- `job_category`: Software Engineer, Data Scientist, Product Manager
- `application_date`: YYYY-MM-DD format
- `selected`: Yes or No

## 🚀 How to Use

1. **Download the CSV:**
   ```bash
   wget https://raw.githubusercontent.com/subodhkc/Demo-Companies/main/nyc-bias-audit/sample-hiring-data.csv
   ```

2. **Upload to HAIEC:**
   - Go to https://haiec.com/dashboard/nyc-hiring
   - Click "New Audit Engagement"
   - Upload `sample-hiring-data.csv`
   - Run bias analysis

3. **View Results:**
   - See selection rates by gender and race
   - View impact ratios and violations
   - Get remediation recommendations

## 📖 What You'll Learn

- How HAIEC calculates selection rates
- How the EEOC 4/5ths rule (80% threshold) works
- What adverse impact looks like in real data
- How to interpret statistical significance tests
- What remediation steps are required

## ⚠️ Important Notes

- **This is synthetic demo data** - Not real candidates
- **Intentionally contains bias** - For educational purposes
- **Do not use in production** - This is for evaluation only
- **Complies with NYC LL144 format** - Shows required fields

## 🔗 Related Resources

- **Live Demo:** https://haiec.com/demo/nyc-bias-audit
- **NYC Bias Audit Service:** https://haiec.com/services/nyc-bias-audit
- **LL144 Compliance Guide:** https://haiec.com/docs/nyc-ll144

## 📝 Use Case

This dataset demonstrates:
- ✅ Proper CSV format for NYC LL144 audits
- ✅ Required demographic fields
- ✅ Selection outcome tracking
- ✅ Job category segmentation
- ✅ Date range documentation

Perfect for:
- Evaluating HAIEC's bias detection
- Understanding LL144 requirements
- Testing your own audit processes
- Training compliance teams

---

**Questions?** Contact us at hello@haiec.com
