# V1 Security Assessment

Project: DevSecOps Security Gate
Version: V1 - Vulnerable Application

## Identified Vulnerabilities

1. SQL Injection
   - Location: app/main.py
   - Cause: Unsafe SQL string construction.

2. Hardcoded Secret
   - Location: app/main.py
   - Cause: Secret stored in source code.

3. Weak Password Hashing
   - Location: app/main.py
   - Cause: SHA-256 used for password storage.

4. Dependency Vulnerabilities
   - Status: Pending Trivy scan.

5. Container Security
   - Status: Pending Docker implementation.

## Security Objective

Demonstrate how automated security tools
identify vulnerabilities before deployment.