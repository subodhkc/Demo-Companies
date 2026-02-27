# HAIEC Demo Evidence Repository

**This is a read-only proof repository. Do not fork, clone, or install the HAIEC GitHub App on this repo.**

> To generate your own trust artifact, install the [HAIEC GitHub App](https://github.com/marketplace/haiec) on **your own repository** and open a PR.

---

## What This Repository Proves

This repo exists solely to demonstrate the **file structure** that HAIEC checks. It shows:

1. **Event-driven verification** — HAIEC triggers on PR events only
2. **Deterministic output** — Same inputs produce same signals
3. **No source code scanning** — Only repository metadata is checked
4. **Update-in-place comments** — One comment per PR, updated on each push

**Important:** Demo artifacts are not available in production. This repo does not generate live artifacts.

## Signals Checked

| Signal | Evidence Type | What HAIEC Checks |
|--------|---------------|-------------------|
| `repo.security_policy.present` | File exists | SECURITY.md at root |
| `repo.codeowners.present` | File exists | .github/CODEOWNERS |
| `repo.branch_protection.enabled` | API config | Branch protection rules |
| `repo.pr_reviews.required` | API config | Required reviewers >= 1 |
| `repo.dependabot.enabled` | File exists | .github/dependabot.yml |
| `repo.ci.present` | File exists | Any .github/workflows/*.yml |
| `repo.force_push.disabled` | API config | Force-push blocked |
| `repo.license.present` | File exists | LICENSE file |
| `repo.changelog.present` | File exists | CHANGELOG.md |
| `repo.activity.recent` | API query | Commit in last 90 days |

## Signals NOT Checked

HAIEC does **NOT**:

- Read, parse, or store source code
- Analyze code quality, complexity, or style
- Scan for secrets, vulnerabilities, or CVEs
- Execute tests or CI pipelines
- Access private data, environment variables, or secrets
- Monitor runtime behavior
- Provide real-time or continuous monitoring
- Issue certifications or legal guarantees

See [What HAIEC Does NOT Do](docs/WHAT-HAIEC-DOES-NOT-DO.md) for details.

## How to Generate Your Own Artifact

**Do not install on this demo repo.** Install on your own repository instead:

1. **Install** the [HAIEC GitHub App](https://github.com/marketplace/haiec) on **your own repo**
2. **Complete OAuth** — This links your GitHub account to HAIEC
3. **Open a PR** on your repository
4. **View the comment** — HAIEC posts an attestation readiness score
5. **Click the artifact link** in the comment to see your verification page

> **Note:** Your dashboard will be empty until you complete OAuth authorization during installation. This is expected behavior.

## Repository Structure

This demo repo includes files that trigger HAIEC signals:

```
├── SECURITY.md          → repo.security_policy.present
├── LICENSE              → repo.license.present
├── CHANGELOG.md         → repo.changelog.present
├── .github/CODEOWNERS   → repo.codeowners.present
├── .github/dependabot.yml → repo.dependabot.enabled
└── .github/workflows/ci.yml → repo.ci.present
```

---

*This repository is a read-only example. It does not generate artifacts and should not be forked or installed on.*
