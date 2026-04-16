# Secure-Access-Management-System
Development of a secure access management system using arm keil studio and jupyter notebook on NUCLEO-G474RERE


# 🔐 Secure Access Management (SAM) System

A hardware-software access control system built on the **NUCLEO-G474RE** (STM32) using **Mbed OS**, a **Python/Tkinter host application**, and a **Supabase** cloud database. Developed and compiled using **Keil Studio**, with a **Jupyter Notebook** for protocol testing and scripting.

---

## 📋 Table of Contents

- [Overview](#overview)
- [System Architecture](#system-architecture)
- [Features](#features)
- [Project Structure](#project-structure)
- [Hardware Requirements](#hardware-requirements)
- [Software Requirements](#software-requirements)
- [Getting Started](#getting-started)
- [Protocol Reference](#protocol-reference)
- [Security Design](#security-design)
- [Known Limitations](#known-limitations)
- [Future Work](#future-work)

---

## Overview

This project implements a role-based, multi-factor secure access management system. A physical button on the NUCLEO board simulates a door access request. The embedded firmware communicates with a host Python GUI over serial, which authenticates users, enforces access policies, and logs every event to a cloud database. HMAC-SHA256 message signing and nonce-based replay protection are used to secure the serial communication channel.

---

## System Architecture

```
┌─────────────────────┐        Serial (UART)        ┌──────────────────────┐
│  NUCLEO-G474RE      │ ◄──── REQ / DEC / ACK ────► │  Python Host GUI     │
│  (Mbed OS / C++)    │                              │  (Tkinter)           │
│                     │                              │                      │
│  - FSM controller   │                              │  - Login / RBAC      │
│  - HMAC verifier    │                              │  - Policy engine     │
│  - LED door lock    │                              │  - Employee MFA      │
└─────────────────────┘                              └────────┬─────────────┘
                                                              │ HTTPS
                                                     ┌────────▼─────────────┐
                                                     │  Supabase (Cloud DB) │
                                                     │  - user_roles table  │
                                                     │  - audit_logs table  │
                                                     └──────────────────────┘
```

**System Flow:**
1. User logs into the host application
2. Button press on embedded device generates a signed `REQ` with a nonce
3. Host verifies the operator's role and time-based access policies
4. Operator optionally triggers employee verification (MFA)
5. Host sends a signed `DEC` (GRANT or REFUSE) back to the device
6. Device validates the HMAC signature and nonce, then executes the action
7. `ACK` is sent back to the host and the event is logged in Supabase

---

## Features

- **HMAC-SHA256 message signing** — every command between host and device is cryptographically signed
- **Nonce-based replay prevention** — each access request uses a unique nonce; stale or replayed commands are rejected
- **Role-Based Access Control (RBAC)** — operator and admin roles with different permission levels and TTL limits
- **Time-based access policies** — operators are restricted to working hours (09:00–18:00)
- **Employee verification (MFA)** — employees must authenticate before access is granted
- **Audit logging** — all access decisions are recorded in Supabase with operator, role, nonce, TTL, and employee details
- **Finite State Machine (FSM)** on the embedded device — states: `LOCKED`, `PENDING`, `UNLOCKED`, `DENIED`
- **Pending timeout** — requests automatically expire after 90 seconds if no decision is received

---

## Project Structure

```
SAM_PROJECT/
├── main.cpp              # Embedded firmware (Mbed OS, HMAC, FSM, serial protocol)
├── mbed_app.json         # Mbed OS build configuration
├── mbed-os.lib           # Mbed OS library reference
├── compile_commands.json # Keil Studio compile database
└── BUILD/                # Compiled output (NUCLEO_G474RE / ARMC6)

sam.ipynb                 # Jupyter Notebook — protocol scripts, HMAC test helpers, Supabase setup

SAM_Limitations_Report.docx  # Full limitations analysis report
```

---

## Hardware Requirements

| Component | Details |
|-----------|---------|
| Board | NUCLEO-G474RE (STM32G474RE) |
| IDE | Keil Studio (Arm Compiler 6) |
| LED | `LED1` — acts as the door actuator |
| Button | `BUTTON1` — simulates a doorbell / access request |
| Communication | USB Serial (UART via ST-Link, 115200 baud) |

---

## Software Requirements

**Embedded side:**
- [Mbed OS](https://os.mbed.com/) (included via `mbed-os.lib`)
- Keil Studio (or Mbed CLI 2)
- Arm Compiler 6 (ARMC6)
- `mbedtls` (bundled with Mbed OS — used for HMAC-SHA256)

**Host side:**
```
pip install pyserial supabase
```

**For Jupyter Notebook testing:**
```
pip install pyserial supabase notebook
```

---

## Getting Started

### 1. Flash the firmware

1. Open the project folder in **Keil Studio**
2. Select target: `NUCLEO_G474RE`
3. Build and flash to the board

### 2. Set up Supabase

Create two tables in your Supabase project:

**`user_roles`**
| column | type |
|--------|------|
| email  | text |
| role   | text (`admin` / `operator`) |

**`audit_logs`**
| column | type |
|--------|------|
| operator_email | text |
| role | text |
| door | int |
| nonce | bigint |
| action | text |
| ttl | int |
| result | text |
| employee_email | text |
| employee_result | text |

Update `SUPABASE_URL` and `SUPABASE_KEY` in the host script with your project credentials.

### 3. Run the host GUI

Open `sam.ipynb` in Jupyter or run the GUI cell directly. Set the correct serial port:

```python
PORT = "COM5"   # Windows — adjust for your system (e.g. /dev/ttyACM0 on Linux)
BAUD = 115200
```

Connect the board, log in with an operator or admin account, then press the physical button to trigger an access request.

---

## Protocol Reference

All messages are newline-terminated (`\r\n`) plain-text strings over serial.

| Direction | Message | Example |
|-----------|---------|---------|
| Board → Host | Access request | `REQ;door=1;nonce=1579392940;reason=doorbell` |
| Host → Board | Grant decision | `DEC;nonce=1579392940;action=GRANT;ttl=5;sig=<64hex>` |
| Host → Board | Refuse decision | `DEC;nonce=1579392940;action=REFUSE;ttl=1;sig=<64hex>` |
| Board → Host | Acknowledgement | `ACK;status=GRANTED` or `ACK;status=REFUSED` or `ACK;status=BAD_SIG` |

**HMAC message format:**  
The string signed is `"nonce|action_char|ttl|door"` — e.g. `"1579392940|G|5|1"` — hashed with SHA-256 using the shared key.

---

## Security Design

### Limitation 1 — Unsecured Serial Channel ✅ Addressed

**Problem:** Serial communication is unencrypted and unauthenticated, making replay attacks and command injection possible.

**Solution:** A **nonce + HMAC-SHA256** scheme is implemented on both ends. Each `REQ` carries a unique nonce generated on the device using `us_ticker_read()` combined with an XOR-shift PRNG. The host must sign the nonce into the `DEC` response. The device verifies the signature and rejects any command with a bad or missing signature (`ACK;status=BAD_SIG`). Previously used nonces are consumed, preventing replay.

### Limitation 2 — No Access Control ✅ Addressed

**Problem:** Without policies, any authenticated user could perform any action.

**Solution:** A **multi-layered access control** model was introduced:
- **RBAC** — roles (`admin`, `operator`) each have a maximum TTL cap
- **Time-based policies** — operators are blocked outside 09:00–18:00
- **Employee MFA** — the employee requesting access must also authenticate via Supabase before the host sends a GRANT
- **Audit logging** — every decision is stored in Supabase with full context for traceability

---

## Known Limitations

| # | Limitation | Status |
|---|-----------|--------|
| 1 | Unsecured serial communication channel | ✅ Resolved (HMAC + nonce) |
| 2 | Lack of proper access control | ✅ Resolved (RBAC + MFA + audit log) |
| 3 | No secure firmware update mechanism | 🔲 Future work |
| 4 | Risk of physical tampering with the embedded device | 🔲 Future work |
| 5 | Dependence on host and network availability | 🔲 Future work |

---

## Future Work

- **Secure OTA firmware updates** — digitally signed firmware images verified on-device before installation
- **Physical tamper protection** — tamper-detection switches, secure enclosures, disabled debug interfaces (JTAG/SWD lock)
- **Offline / fallback mode** — cached access policies stored locally on the device to handle host crashes or network outages without full system failure

---

## Built With

- [Mbed OS](https://os.mbed.com/) — embedded RTOS and HAL
- [Arm Mbed TLS](https://tls.mbed.org/) — HMAC-SHA256 implementation
- [Supabase](https://supabase.com/) — cloud database and authentication
- [Tkinter](https://docs.python.org/3/library/tkinter.html) — Python GUI
- [Keil Studio](https://www.keil.arm.com/) — IDE and compiler
- [Jupyter Notebook](https://jupyter.org/) — protocol testing and scripting
