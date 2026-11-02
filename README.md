# 🛡️ Junk Defense Systems
### Modular Defensive Security Operations & Threat Monitoring Suite

> **Theme:** SSSS.GRIDMAN / Gridman Universe  
> **Author:** BlueSilverX4  
> **Environment:** Bare-Metal Defensive SOC Lab (Kali Linux)  
> **Framework:** NIST Cybersecurity Framework (CSF) 2.0

[![NIST CSF](https://img.shields.io/badge/NIST%20CSF-v2.0-blue.svg)](#nist-csf-alignment)
[![Architecture](https://img.shields.io/badge/Security-Blue%20Team%20%2F%20SOC-green.svg)](#architecture-overview)
[![Python](https://img.shields.io/badge/Python-3.11%2B-brightgreen.svg)](#technology-stack)
[![License](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

---

## 🌌 Overview

**Junk Defense Systems** is a modular defensive Security Operations Center (SOC) suite inspired by the digital-world defense mechanisms of *SSSS.GRIDMAN*.

Developed within a bare-metal defensive lab environment, the project demonstrates a layered security architecture designed to monitor, detect, restrict, and report suspicious activity across multiple defensive components.

The system integrates five standalone security modules covering:

- **File Integrity Monitoring (FIM):** Cryptographic baseline verification and unauthorized file-change detection.
- **Network Deception:** Low-interaction honeypot infrastructure for capturing suspicious connection attempts.
- **Identity & Access Management (IAM):** Role-Based Access Control (RBAC) and JWT session authentication.
- **Web Application Security:** HTTP inspection and malicious payload detection through a lightweight WAF.
- **Security Operations & Incident Reporting:** Centralized telemetry aggregation and incident reporting.

The objective is to demonstrate how independent defensive components can operate as a unified security monitoring and incident visibility platform.

---

## 🏗️ Architecture Overview

The repository is organized into five independent defensive modules, each representing a specific security control or SOC operational function.

```text
junk-defense-systems/
│
├── 01-reality-integrity-monitor/
│   └── File Integrity Monitoring & Forensic Hashing
│
├── 02-hyper-world-honeypot/
│   └── Low-Interaction SSH & Network Deception
│
├── 03-hyper-agent-iam/
│   └── Zero-Trust IAM, RBAC & JWT Authentication
│
├── 04-anti-kaiju-waf/
│   └── Web Application Firewall & Payload Inspection
│
└── 05-incident-command-center/
    └── SOC Telemetry Aggregation & Incident Reporting
```

---

## 🔍 Module Breakdown

### 1. 🌌 Gridman Reality Integrity Monitor
**Directory:** `01-reality-integrity-monitor`

**Concept:** Inspired by reality alterations within the Computer World, this component monitors system integrity and identifies unauthorized changes to protected files.

**Core Functionality:**
- Calculates cryptographic SHA-256 hashes to establish file integrity baselines.
- Detects unauthorized file modifications, creations, and deletions.
- Compares current file states against established baselines.
- Generates structured detection alerts.

**Telemetry Output:**
- `integrity_events.log`

**Security Focus:** File Integrity Monitoring (FIM), host-based detection, and forensic verification.

---

### 2. 🍯 Hyper World Honeypot
**Directory:** `02-hyper-world-honeypot`

**Concept:** A defensive deception mechanism designed to simulate vulnerable infrastructure and attract suspicious network activity away from legitimate assets.

**Core Functionality:**
- Operates a low-interaction TCP socket listener on port `2222`.
- Presents simulated OpenSSH service banners.
- Captures unauthorized connection attempts and suspicious payloads.
- Records potential brute-force activity and network reconnaissance.
- Generates structured JSON threat telemetry.

**Telemetry Output:**
- `honeypot_attacks.json`

**Security Focus:** Network deception, reconnaissance detection, and threat intelligence collection.

---

### 3. 🔑 Hyper Agent IAM & Access Manager
**Directory:** `03-hyper-agent-iam`

**Concept:** Implements an identity-based access control layer that restricts privileged defensive operations to authenticated users.

**Core Functionality:**
- Implements Role-Based Access Control (RBAC).
- Uses JSON Web Tokens (JWT) with HS256 signing.
- Validates token signatures and expiration timestamps.
- Detects unauthorized authentication attempts.
- Identifies invalid or tampered session tokens.

**Telemetry Output:**
- `iam_access.log`

**Security Focus:** Identity management, authentication, authorization, and session security.

---

### 4. 🧱 Anti-Kaiju Web Application Firewall
**Directory:** `04-anti-kaiju-waf`

**Concept:** A lightweight HTTP inspection perimeter designed to identify and reject common web application attack payloads.

**Core Functionality:**
- Inspects incoming HTTP requests.
- Uses regular-expression signature matching to identify suspicious payloads.
- Detects common attack patterns, including:
  - SQL Injection (SQLi)
  - Cross-Site Scripting (XSS)
  - Directory Traversal
- Returns HTTP `403 Forbidden` responses for blocked requests.
- Records detected and blocked payloads in structured JSON telemetry.

**Telemetry Output:**
- `waf_blocked_attacks.json`

**Security Focus:** Application-layer defense, HTTP inspection, and malicious payload detection.

---

### 5. 🚨 Incident Response Command Center
**Directory:** `05-incident-command-center`

**Concept:** The centralized SOC reporting component responsible for consolidating telemetry generated by the four underlying defensive modules.

**Core Functionality:**
- Ingests security events from the FIM, Honeypot, IAM, and WAF components.
- Parses and normalizes multi-source security telemetry.
- Builds an aggregated incident execution timeline.
- Tracks event classifications, severity indicators, and incident counts.
- Produces a consolidated SOC incident report.

**Telemetry Output:**
- `soc_incident_report.json`

**Security Focus:** Centralized logging, incident visibility, event correlation, and SOC reporting.

---

## 📋 NIST CSF 2.0 Alignment

The project maps its defensive modules to the NIST Cybersecurity Framework (CSF) 2.0 functions.

| NIST Function | Module | Security Implementation |
|---|---|---|
| IDENTIFY | Hyper Agent IAM | Identity management and access control |
| PROTECT | Hyper Agent IAM | RBAC, JWT, and HS256 authentication |
| PROTECT | Anti-Kaiju WAF | HTTP inspection and payload filtering |
| DETECT | Reality Integrity Monitor | SHA-256 baselines and FIM |
| DETECT | Hyper World Honeypot | Network probing and threat capture |
| RESPOND | Incident Command Center | Security event aggregation and incident reporting |
| RECOVER | Incident Command Center | Consolidated incident records supporting investigation and recovery workflows |

---

## ⚙️ Technology Stack

| Technology | Purpose |
|---|---|
| Python 3.11+ | Defensive module development |
| Kali Linux / Kali Purple | Bare-metal security lab |
| SHA-256 | Cryptographic file integrity verification |
| PyJWT | JWT authentication and token validation |
| Flask | Web application and HTTP inspection |
| TCP Sockets | Honeypot network listener |
| JSON | Structured security telemetry |
| Regular Expressions | Attack signature inspection |

---

## 🚀 Lab Setup & Verification

### Quick Start

Clone the repository:

```bash
git clone https://github.com/BlueSilverX4/junk-defense-systems.git

cd junk-defense-systems
```

### 1. Initialize the Hyper Agent IAM Environment

```bash
cd 03-hyper-agent-iam

python3 -m venv venv

source venv/bin/activate

pip install pyjwt

deactivate

cd ..
```

### 2. Initialize the Anti-Kaiju WAF Environment

```bash
cd 04-anti-kaiju-waf

python3 -m venv venv

source venv/bin/activate

pip install flask

deactivate

cd ..
```

### 3. Execute the Incident Command Center

```bash
cd 05-incident-command-center

python3 src/incident_command_center.py
```

**Note:** The Incident Command Center expects telemetry generated by the underlying modules. Run the appropriate module components first if their event logs have not yet been populated.

---

## 📊 Key Achievements & Telemetry Validation

During initial defensive testing, the Incident Response Command Center successfully parsed and aggregated **930+ multi-vector security events** across the active lab components.

### Sample Security Event Timeline

```text
=====================================================================
TIMESTAMP            | MODULE          | STATUS / THREAT LEVEL
=====================================================================
2026-11-01 07:55:07  | Reality_Monitor | MODIFICATION
2026-11-01 08:36:13  | Honeypot        | KAIJU_INTRUSION_DETECTED
2026-11-01 16:43:07  | IAM_Access      | Success (JWT Issued)
2026-11-01 16:43:08  | IAM_Access      | Denied (Unauthorized User)
2026-11-02 06:26:09  | WAF_Perimeter   | BLOCKED_AND_DEFEATED (SQLi / XSS)
=====================================================================
```

### Demonstrated Defensive Capabilities

- **Host Monitoring:** Detection of unauthorized file modifications.
- **Network Monitoring:** Capture of suspicious connection attempts.
- **Identity Security:** Authentication success and unauthorized access denial.
- **Application Security:** Detection and blocking of malicious HTTP payloads.
- **SOC Visibility:** Aggregation of 930+ security events into centralized incident reporting.

---

## 🎯 Project Objectives

Junk Defense Systems demonstrates practical defensive security engineering through modular development and independent security controls.

The project emphasizes:

1. Defense-in-depth architecture.
2. Host-based and network-based threat detection.
3. Identity-centric access management.
4. Application-layer attack prevention.
5. Centralized security telemetry and incident visibility.
6. NIST CSF 2.0-aligned defensive operations.

---

## 📜 License & Author

**Author:** BlueSilverX4  
**License:** MIT License

Developed as part of an independent defensive cybersecurity research and SOC engineering portfolio.

**Protect the Grid. Monitor the System. Defend Reality.** 🛡️
