# Phishing Detection System

A lightweight CLI tool that analyzes URLs for common phishing indicators and returns a risk verdict.

## Features
- IP-based URL detection
- URL length check
- HTTPS vs HTTP check
- URL shortener detection
- Blacklist lookup (local)
- Suspicious/lookalike domain detection
- Color-coded terminal output

## Requirements
- Python 3.8+

## Installation

```bash
pip install -r requirements.txt
```

## Usage

```bash
python main.py --url <URL>
```

### Examples

```bash
python main.py --url https://google.com
python main.py --url http://192.168.1.1/login
python main.py --url https://paypa1.com/verify
python main.py --url https://bit.ly/abc123
```

## Sample Output

```
  Analyzing: http://192.168.1.1/login
───────────────────────────────────────────────────────
  [!] IP-Based URL        →  SUSPICIOUS   URL uses a raw IP address (192.168.1.1)
  [✓] URL Length          →  OK           URL length is normal (26 characters).
  [!] HTTPS               →  SUSPICIOUS   URL uses HTTP instead of HTTPS (not secure).
  [✓] URL Shortener       →  OK           No URL shortener detected.
  [✓] Blacklist           →  OK           Domain not found in blacklist.
  [✓] Suspicious Domain   →  OK           Domain does not appear suspicious.

───────────────────────────────────────────────────────
  Final Verdict:  [✗] DANGEROUS
───────────────────────────────────────────────────────
```

## Verdict Logic

| Conditions                          | Verdict    |
|-------------------------------------|------------|
| Any DANGEROUS check, or 2+ SUSPICIOUS | DANGEROUS  |
| Exactly 1 SUSPICIOUS check          | SUSPICIOUS |
| All checks pass                     | SAFE       |

## Running Tests

```bash
python -m pytest tests/
```

## Project Structure

```
phishing-detection-system/
├── main.py
├── requirements.txt
├── README.md
├── checks/
│   ├── ip_check.py
│   ├── length_check.py
│   ├── https_check.py
│   ├── shortener_check.py
│   ├── blacklist_check.py
│   └── domain_check.py
├── data/
│   └── blacklist.txt
└── tests/
    ├── test_ip_check.py
    ├── test_length_check.py
    └── test_blacklist_check.py
```
