import time, json, os
LOG_PATH = "logs.jsonl"

RULES = {
    "bad_hmac": {"sev":"high","desc":"Message failed integrity check"},
    "rate_limit": {"sev":"medium","desc":"Client exceeded message rate"},
    "anomaly": {"sev":"medium","desc":"Telemetry value out of bounds"},
    "exception": {"sev":"high","desc":"Gateway exception occurred"},
}

def alert_print(rec, rule):
    ts = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(rec["t"]))
    print(f"[{ts}] ALERT ({rule['sev']}): {rule['desc']} | ip={rec.get('ip')} | details={json.dumps(rec.get('event'))}")

def tail_file(path):
    with open(path, "r", encoding="utf-8") as f:
        f.seek(0, os.SEEK_END)
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.3)
                continue
            try:
                rec = json.loads(line)
            except Exception:
                continue
            rule = RULES.get(rec.get("kind"))
            if rule:
                alert_print(rec, rule)

if __name__ == "__main__":
    print("IDS agent watching logs.jsonl ...")
    if not os.path.exists(LOG_PATH):
        open(LOG_PATH, "a").close()
    tail_file(LOG_PATH)
