# V1 - Vulnerability Report

## 1. SQL Injection
Location: app/main.py
Issue: User input is directly inserted into SQL query.
Impact: An attacker may manipulate database queries.

## 2. Hardcoded Secret
Location: app/main.py
Issue: Secret is stored directly in source code.
Impact: Sensitive configuration could be exposed.

## 3. Weak Password Hashing
Location: app/main.py
Issue: SHA-256 is used for password storage.
Impact: Fast hashing makes password cracking easier
if password hashes are exposed.

## 4. Outdated Dependencies
Status: Pending controlled demonstration.

## 5. Insecure Docker Configuration
Status: Pending Phase 3.