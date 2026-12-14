#!/usr/bin/python3
import json
import sys
from datetime import datetime, timezone

IR_LOG = "/var/ossec/logs/xss-ir.jsonl"
AR_LOG = "/var/ossec/logs/active-responses.log"


def log_ar(text):
    stamp = datetime.now(timezone.utc).strftime("%Y/%m/%d %H:%M:%S")
    with open(AR_LOG, "a", encoding="utf-8") as fh:
        fh.write(f"{stamp} custom-xss-ir.py: {text}\n")


def main():
    try:
        msg = json.loads(sys.stdin.readline())
    except ValueError:
        log_ar("invalid JSON input")
        return 0

    if msg.get("command") != "add":
        return 0

    alert = msg.get("parameters", {}).get("alert", {})
    rule = alert.get("rule", {})
    data = alert.get("data", {})
    record = {
        "time": datetime.now(timezone.utc).isoformat(),
        "rule_id": rule.get("id"),
        "rule_level": rule.get("level"),
        "description": rule.get("description"),
        "srcip": data.get("srcip") or alert.get("srcip"),
        "http_status": data.get("id"),
        "url": data.get("url"),
        "user_agent": data.get("user_agent"),
        "full_log": alert.get("full_log"),
    }

    with open(IR_LOG, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, separators=(",", ":")) + "\n")

    log_ar(f"xss incident recorded rule {record['rule_id']} srcip {record['srcip']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
