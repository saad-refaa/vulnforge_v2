# Vulnerability Report
**Date:** 2026-12-01
**Finder:** VULNFORGE (evidence-first engine)
**Findings:** 4

---

## Executive Summary

This automated engagement discovered **4 verifiable vulnerabilities** with raw evidence captured on disk. All findings include deterministic reproduction commands.

| Severity | Count |
|---|---|
| Critical | 1 |
| High | 2 |
| Medium | 1 |

---

## Detailed Findings

### Finding 1: Cross-Site Scripting (reflected/DOM)

- **Severity:** High (CVSS )
- **Confidence:** 78/100
- **CWE:** 79
- **Endpoint:** `http://127.0.0.1:9900/search?q=%3Cscript%3E%24VF_XSS%24%3C%2Fscript%3E`
- **Method:** GET
- **Param:** `xss_q_<script>$VF_XSS$</script>`

**Impact:**
> Arbitrary JavaScript execution in victim browser; session hijack, credential theft, or action-as-user.

**Remediation:**
> Encode output contextually (HTML entity/JS string/CSP) on reflection.

**Steps to Reproduce:**
```bash
$ curl -sS 'http://127.0.0.1:9900/search?q=%3Cscript%3E%24VF_XSS%24%3C%2Fscript%3E'
```

### Finding 2: Open Redirect

- **Severity:** Medium (CVSS )
- **Confidence:** 80/100
- **CWE:** 601
- **Endpoint:** `http://127.0.0.1:9900/redirect?url=https%3A%2F%2Fmalicious.example.com`
- **Method:** GET
- **Param:** `open_redirect_url_https://malicious.example.com`

**Impact:**
> Phishing via trusted domain redirect; OAuth/state token theft when chained.

**Remediation:**
> Validate redirect targets against allowlist / absolute URLs to same origin.

**Steps to Reproduce:**
```bash
$ curl -v 'http://127.0.0.1:9900/redirect?url=https%3A%2F%2Fmalicious.example.com'
```

### Finding 3: SQL Injection

- **Severity:** Critical (CVSS )
- **Confidence:** 75/100
- **CWE:** 89
- **Endpoint:** `http://127.0.0.1:9900/sqli?q=%27+OR+%271%27%3D%271`
- **Method:** GET
- **Param:** `sqli_q_' OR '1'='1`

**Impact:**
> Unauthorised database read/write/execute; potential RCE via xp_cmdshell/file write.

**Remediation:**
> Parameterised queries / prepared statements. No user input in SQL concatenation.

**Steps to Reproduce:**
```bash
$ # Screenshot: send payload ' OR 1=1 --  at target param
```

### Finding 4: Insecure Direct Object Reference / Broken Access Control

- **Severity:** High (CVSS )
- **Confidence:** 85/100
- **CWE:** 639
- **Endpoint:** `http://127.0.0.1:9900/profile/2`
- **Method:** GET
- **Param:** `idor_path_http://127.0.0.1:9900/profile/`

**Impact:**
> Any authenticated (or unauthenticated) user can read other users' private resources by changing the ID parameter.

**Remediation:**
> Add ownership checks: verify the requesting user owns the requested resource before returning data.

**Steps to Reproduce:**
```bash
$ # Change numeric ID in path to access another user's data
```
