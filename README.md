# MFA & IAM Security Lab with Wazuh SIEM

## Project Overview

A hands-on Identity and Access Management (IAM) security lab
built using Python, Flask, SQLite and Wazuh SIEM.

The project demonstrates authentication security, access control,
cryptographic protection, centralized security monitoring and
detection of suspicious authentication activity.

## Security Features

- Argon2 password hashing
- Time-based One-Time Password (TOTP) authentication
- Fernet encryption of MFA secrets
- Cryptographically generated recovery codes
- SHA-256 recovery code hashing
- Single-use recovery code enforcement
- Account lockout after repeated authentication failures
- Authentication rate limiting
- Role-Based Access Control (RBAC)
- CSRF protection
- Recent TOTP verification for administrator access
- Administrator account unlock functionality
- Structured JSON security audit logging
- Real-time Wazuh SIEM monitoring
- Brute-force event correlation
- MITRE ATT&CK mapping

## Architecture

```mermaid
flowchart TD
    A[User or Administrator] --> B[Flask IAM Application]
    B --> C[Password Verification - Argon2]
    C --> D[TOTP or Recovery Authentication]
    D --> E[RBAC and Access Control]
    E --> F[Secure Dashboard]
    E --> G[Security Administration]

    B --> H[(SQLite Database)]
    B --> I[Local Fernet Encryption Key]
    B --> J[JSON Security Audit Log]

    J --> K[Windows Wazuh Agent]
    K --> L[Wazuh Manager - Ubuntu VM]
    L --> M[Custom Detection Rules]
    M --> N[Wazuh Indexer]
    N --> O[Wazuh Dashboard]
```

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Application development |
| Flask | Web application framework |
| SQLite | Local database |
| Argon2 | Password hashing |
| PyOTP | TOTP authentication |
| Fernet | MFA secret encryption |
| Flask-Limiter | Rate limiting |
| Wazuh 4.14.7 | SIEM and security monitoring |
| Windows 11 | Application host |
| Ubuntu | Wazuh server |
| VirtualBox | Virtualization |

## Wazuh Detection Rules

| Rule ID | Detection | Severity |
|---|---|---|
| 110101 | Successful authentication | 3 |
| 110102 | Failed password attempt | 5 |
| 110103 | Failed MFA verification | 7 |
| 110104 | Account lockout | 10 |
| 110105 | Unauthorized access | 10 |
| 110106 | Recovery code authentication | 7 |
| 110107 | CSRF validation failure | 8 |
| 110108 | Rate limit exceeded | 7 |
| 110109 | Possible brute-force attack | 12 |
| 110110 | Administrator account unlock | 6 |
| 110111 | Blocked account unlock attempt | 8 |

## MITRE ATT&CK

- Tactic: Credential Access
- Technique: T1110 - Brute Force
- Detection: Correlation of repeated failed password attempts
  against the same username.

## Security Validation

The following scenarios were tested in an isolated lab:

- Successful authentication with password and TOTP
- Invalid password rejection
- Invalid MFA code rejection
- Account lockout
- Unauthorized administrator access
- Recovery code authentication and reuse rejection
- CSRF request rejection
- Administrator account unlocking
- Wazuh authentication event detection
- Level 12 brute-force correlation alert
- Privileged account management monitoring

## Local Installation

Prerequisites:

- Python 3.13
- Windows PowerShell
- An optional Wazuh environment for SIEM integration

Create a virtual environment:

```powershell
python -m venv .venv
```

Install dependencies:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Start the application:

```powershell
.\.venv\Scripts\python.exe app.py
```

Open http://127.0.0.1:5000 in your browser.

## Security Considerations

Sensitive runtime files, databases, encryption keys,
recovery codes and private logs are intentionally excluded.

This is an educational security lab, not a production-ready
identity provider. Production deployment would require HTTPS,
persistent session configuration, additional hardening,
secure key management and comprehensive security testing.

## Skills Demonstrated

- Identity and Access Management
- Authentication and Authorization
- Security Monitoring
- SIEM Rule Development
- Log Analysis
- Credential Protection
- Incident Detection
- Python Security Development
- Windows and Linux Administration

## Author

Solekhdzhon Khuseynov

Computer Systems Technology - Network & Security

CUNY New York City College of Technology

## Project Screenshots

### Successful MFA Authentication
![Authentication](screenshots/01-authentication-success.webp)

### Brute-Force Detection - Level 12
![Brute Force](screenshots/04-brute-force-level-12.webp)

### Administrator Account Unlock Monitoring
![Account Unlock](screenshots/05-admin-unlock-alert.webp)

### Additional Documentation

- [Security Testing Screenshots](screenshots/README.md)
- [Wazuh Integration](wazuh/README.md)
- [Custom Detection Rules](wazuh/mfa_security_rules.xml)

