# Vulnerability Report
**Date:** 2026-12-01
**Finder:** VULNFORGE (evidence-first engine)
**Findings:** 11

---

## Executive Summary

This automated engagement discovered **11 verifiable vulnerabilities** with raw evidence captured on disk. All findings include deterministic reproduction commands.

| Severity | Count |
|---|---|
| High | 11 |

---

## Detailed Findings

### Finding 1: Cross-Site Scripting (reflected/DOM)

- **Severity:** High (CVSS )
- **Confidence:** 78/100
- **CWE:** 79
- **Endpoint:** `http://127.0.0.1:9900/search?q=%24VF_XSS%24`
- **Method:** GET
- **Param:** `xss_q_$VF_XSS$`

**Impact:**
> Arbitrary JavaScript execution in victim browser; session hijack, credential theft, or action-as-user.

**Remediation:**
> Encode output contextually (HTML entity/JS string/CSP) on reflection.

**Steps to Reproduce:**
```bash
$ curl -sS 'http://127.0.0.1:9900/search?q=%24VF_XSS%24'
```

### Finding 2: Cross-Site Scripting (reflected/DOM)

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

### Finding 3: Cross-Site Scripting (reflected/DOM)

- **Severity:** High (CVSS )
- **Confidence:** 78/100
- **CWE:** 79
- **Endpoint:** `http://127.0.0.1:9900/search?q=javascript%3A%24VF_XSS%24`
- **Method:** GET
- **Param:** `xss_q_javascript:$VF_XSS$`

**Impact:**
> Arbitrary JavaScript execution in victim browser; session hijack, credential theft, or action-as-user.

**Remediation:**
> Encode output contextually (HTML entity/JS string/CSP) on reflection.

**Steps to Reproduce:**
```bash
$ curl -sS 'http://127.0.0.1:9900/search?q=javascript%3A%24VF_XSS%24'
```

### Finding 4: Cross-Site Scripting (reflected/DOM)

- **Severity:** High (CVSS )
- **Confidence:** 78/100
- **CWE:** 79
- **Endpoint:** `http://127.0.0.1:9900/search?q=onerror%3D%24VF_XSS%24`
- **Method:** GET
- **Param:** `xss_q_onerror=$VF_XSS$`

**Impact:**
> Arbitrary JavaScript execution in victim browser; session hijack, credential theft, or action-as-user.

**Remediation:**
> Encode output contextually (HTML entity/JS string/CSP) on reflection.

**Steps to Reproduce:**
```bash
$ curl -sS 'http://127.0.0.1:9900/search?q=onerror%3D%24VF_XSS%24'
```

### Finding 5: Cross-Site Scripting (reflected/DOM)

- **Severity:** High (CVSS )
- **Confidence:** 78/100
- **CWE:** 79
- **Endpoint:** `http://127.0.0.1:9900/search?q=%22%3E%3Cimg+src%3Dx+onerror%3D%22%24VF_XSS%24%22%3E`
- **Method:** GET
- **Param:** `xss_q_"><img src=x onerror="$VF_XSS$`

**Impact:**
> Arbitrary JavaScript execution in victim browser; session hijack, credential theft, or action-as-user.

**Remediation:**
> Encode output contextually (HTML entity/JS string/CSP) on reflection.

**Steps to Reproduce:**
```bash
$ curl -sS 'http://127.0.0.1:9900/search?q=%22%3E%3Cimg+src%3Dx+onerror%3D%22%24VF_XSS%24%22%3E'
```

### Finding 6: Cross-Site Scripting (reflected/DOM)

- **Severity:** High (CVSS )
- **Confidence:** 78/100
- **CWE:** 79
- **Endpoint:** `http://127.0.0.1:9900/search?q=%22%3E%3Csvg%2Fonload%3D%22%24VF_XSS%24%22%3E`
- **Method:** GET
- **Param:** `xss_q_"><svg/onload="$VF_XSS$">`

**Impact:**
> Arbitrary JavaScript execution in victim browser; session hijack, credential theft, or action-as-user.

**Remediation:**
> Encode output contextually (HTML entity/JS string/CSP) on reflection.

**Steps to Reproduce:**
```bash
$ curl -sS 'http://127.0.0.1:9900/search?q=%22%3E%3Csvg%2Fonload%3D%22%24VF_XSS%24%22%3E'
```

### Finding 7: Cross-Site Scripting (reflected/DOM)

- **Severity:** High (CVSS )
- **Confidence:** 78/100
- **CWE:** 79
- **Endpoint:** `http://127.0.0.1:9900/redirect?url=%24VF_XSS%24`
- **Method:** GET
- **Param:** `xss_url_$VF_XSS$`

**Impact:**
> Arbitrary JavaScript execution in victim browser; session hijack, credential theft, or action-as-user.

**Remediation:**
> Encode output contextually (HTML entity/JS string/CSP) on reflection.

**Steps to Reproduce:**
```bash
$ curl -sS 'http://127.0.0.1:9900/redirect?url=%24VF_XSS%24'
```

### Finding 8: Cross-Site Scripting (reflected/DOM)

- **Severity:** High (CVSS )
- **Confidence:** 78/100
- **CWE:** 79
- **Endpoint:** `http://127.0.0.1:9900/redirect?url=%3Cscript%3E%24VF_XSS%24%3C%2Fscript%3E`
- **Method:** GET
- **Param:** `xss_url_<script>$VF_XSS$</script>`

**Impact:**
> Arbitrary JavaScript execution in victim browser; session hijack, credential theft, or action-as-user.

**Remediation:**
> Encode output contextually (HTML entity/JS string/CSP) on reflection.

**Steps to Reproduce:**
```bash
$ curl -sS 'http://127.0.0.1:9900/redirect?url=%3Cscript%3E%24VF_XSS%24%3C%2Fscript%3E'
```

### Finding 9: Cross-Site Scripting (reflected/DOM)

- **Severity:** High (CVSS )
- **Confidence:** 78/100
- **CWE:** 79
- **Endpoint:** `http://127.0.0.1:9900/redirect?url=onerror%3D%24VF_XSS%24`
- **Method:** GET
- **Param:** `xss_url_onerror=$VF_XSS$`

**Impact:**
> Arbitrary JavaScript execution in victim browser; session hijack, credential theft, or action-as-user.

**Remediation:**
> Encode output contextually (HTML entity/JS string/CSP) on reflection.

**Steps to Reproduce:**
```bash
$ curl -sS 'http://127.0.0.1:9900/redirect?url=onerror%3D%24VF_XSS%24'
```

### Finding 10: Cross-Site Scripting (reflected/DOM)

- **Severity:** High (CVSS )
- **Confidence:** 78/100
- **CWE:** 79
- **Endpoint:** `http://127.0.0.1:9900/redirect?url=%22%3E%3Cimg+src%3Dx+onerror%3D%22%24VF_XSS%24%22%3E`
- **Method:** GET
- **Param:** `xss_url_"><img src=x onerror="$VF_XSS$`

**Impact:**
> Arbitrary JavaScript execution in victim browser; session hijack, credential theft, or action-as-user.

**Remediation:**
> Encode output contextually (HTML entity/JS string/CSP) on reflection.

**Steps to Reproduce:**
```bash
$ curl -sS 'http://127.0.0.1:9900/redirect?url=%22%3E%3Cimg+src%3Dx+onerror%3D%22%24VF_XSS%24%22%3E'
```

### Finding 11: Cross-Site Scripting (reflected/DOM)

- **Severity:** High (CVSS )
- **Confidence:** 78/100
- **CWE:** 79
- **Endpoint:** `http://127.0.0.1:9900/redirect?url=%22%3E%3Csvg%2Fonload%3D%22%24VF_XSS%24%22%3E`
- **Method:** GET
- **Param:** `xss_url_"><svg/onload="$VF_XSS$">`

**Impact:**
> Arbitrary JavaScript execution in victim browser; session hijack, credential theft, or action-as-user.

**Remediation:**
> Encode output contextually (HTML entity/JS string/CSP) on reflection.

**Steps to Reproduce:**
```bash
$ curl -sS 'http://127.0.0.1:9900/redirect?url=%22%3E%3Csvg%2Fonload%3D%22%24VF_XSS%24%22%3E'
```
