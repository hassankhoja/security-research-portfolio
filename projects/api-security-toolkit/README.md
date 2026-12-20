# API Security Testing Toolkit

A non-destructive HTTP response posture checker and a manual API authorization test plan.

## Features
- Checks common browser security response headers.
- Reports HTTPS use and final response status.
- Uses GET only; does not fuzz, brute-force, authenticate, or modify data.
- Uses Python standard library only.
- Supports JSON output and request timeouts.

## Run
python security_headers.py https://api.example.test
python security_headers.py http://127.0.0.1:5000 --json

Only assess systems you own or have explicit written authorization to test. Header presence is not proof of security and missing headers are not automatically vulnerabilities.
