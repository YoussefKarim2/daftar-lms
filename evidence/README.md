# Evidence

Raw output from the security tests in the report (section 5). Each file says at the top how it was made.

| File | What it shows | Report |
|---|---|---|
| `01_baseline_scan.txt` | Bandit and code review of the first, deliberately weak build: SQL injection, stored XSS, weak settings | 2.2, T-01, T-03 |
| `02_cookie_header_jwt_audit.txt` | Cookie flags, security headers and a decoded API token from the live set-up | T-10, T-13 |
| `03_post_fix.txt` | First retest after hardening (headers, deploy check) | T-17 |
| `04_vulnerability_scans.txt` | SQLMap before and after, Nikto, Nmap, pip-audit, Bandit | T-01, T-18, T-19 |
| `09_load_baseline.txt` | Load tests at 50 and 500 users, and the rate-limit bug they found | T-05, T-20 |
| `10_zap_and_replay.txt` | OWASP ZAP scans (first run, fixes, rescans) and replay attacks | T-02, T-06 to T-12 |
| `11_antivirus.txt` | ClamAV with a clean file, the EICAR test file and EICAR hidden in a .docx | T-14 |
| `12_backup_and_audit_chain.txt` | Encrypted backup run, wrong-key and tamper tests, audit log tamper tests | T-16 |
| `13_live_requirements_check.txt` | 19 requirement checks against the running site, all passing, plus the browser sign-in fix (T-21) | 5.2, Section 7 |
| `14_p3_features.txt` | Signed transcript checked online and offline, tampered copy rejected; alerts raised by real attacks | T-22, T-23, Section 7 |
| `zap/` | The full ZAP HTML reports | T-06 to T-09 |

Numbers 05 to 08 are not used; the files kept their original names so the report references stay valid.
