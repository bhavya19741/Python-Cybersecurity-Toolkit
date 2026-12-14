# 🛡️ Python Cybersecurity Toolkit

A collection of beginner-friendly Python tools developed to explore practical cybersecurity concepts, security automation, file integrity verification, log analysis, and network reconnaissance.

## 👨‍💻 About This Project

This project is part of my hands-on cybersecurity learning journey as an MCA Cyber Security student.

The toolkit demonstrates how Python can be used to automate basic security tasks and understand common cybersecurity operations.

## 🚀 Features

| Tool | Description |
|---|---|
| Password Checker | Evaluates password complexity |
| SHA-256 Hash Generator | Generates cryptographic file hashes |
| Security Log Analyzer | Identifies repeated failed login events |
| TCP Port Scanner | Checks TCP port availability on authorized systems |

## 📁 Project Structure

```text
Python-Cybersecurity-Toolkit/
│
├── password_checker.py
├── hash_generator.py
├── log_analyzer.py
├── port_scanner.py
├── sample_auth.log
└── README.md
```

## ⚙️ Requirements

- Python 3.8 or above
- No external Python packages required

## 💻 Installation

Clone the repository:

```bash
git clone https://github.com/bhavya19741/Python-Cybersecurity-Toolkit.git
```

Navigate into the project:

```bash
cd Python-Cybersecurity-Toolkit
```

## ▶️ Usage

### 1. Password Strength Checker

```bash
python password_checker.py
```

Checks password length, uppercase letters, lowercase letters, numbers, and special characters.

### 2. SHA-256 Hash Generator

```bash
python hash_generator.py
```

Enter a local file path to generate its SHA-256 hash.

### 3. Security Log Analyzer

```bash
python log_analyzer.py sample_auth.log --threshold 5
```

Analyzes authentication logs and reports repeated failed login attempts.

### 4. TCP Port Scanner

```bash
python port_scanner.py 127.0.0.1 --start 1 --end 1024
```

Scans TCP ports on your own local machine.

## 🔐 Cybersecurity Concepts Covered

- Password security
- Cryptographic hashing
- File integrity verification
- Authentication log analysis
- IP address extraction
- TCP networking
- Port scanning
- Basic security monitoring

## 🎯 Learning Objectives

- Apply Python to practical cybersecurity problems.
- Understand basic security automation.
- Learn log analysis and network fundamentals.
- Develop reusable security utilities.

## ⚠️ Disclaimer

This project is intended strictly for educational purposes and authorized security testing.

Only scan systems that you own or have explicit permission to assess.

## 👨‍💻 Author

**Bhavya Kumar**

MCA Cyber Security Student | Aspiring Cloud Security Engineer

- GitHub: https://github.com/bhavya19741
- LinkedIn: https://www.linkedin.com/in/bhavya-kumar-81924b246/

---

⭐ If you find this project useful, consider giving it a star!
