# Installation Guide

CyberHunter requires **Python 3.10+** and has **zero external dependencies**.

## Linux / macOS / Kali / Termux
```bash
git clone https://github.com/parjapatuishant-lgtm/cyberhunter.git
cd cyberhunter

# Create and activate a virtual environment
python3 -m venv .venv
source .venv/bin/activate

# Install in editable mode
pip install -e .

# Verify
cyberhunter --help
```
To run without installing, execute from the repository root (`/path/to/cyberhunter`):
```bash
python3 -m cyberhunter --help
```

## Windows (PowerShell / CMD)
```powershell
git clone https://github.com/parjapatuishant-lgtm/cyberhunter.git
cd cyberhunter

# Create and activate a virtual environment (PowerShell)
python -m venv .venv
.venv\Scripts\Activate.ps1

# Install
python -m pip install -e .

# Verify
cyberhunter --help
```
*(In Windows CMD, activate with `.venv\Scripts\activate.bat`.)*
