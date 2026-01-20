#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Anonymous, reproducible domain testing framework
Input : txt file, one line per record: <domain> <cname>
Output: jsonl file, one JSON object per line
"""

import dns.resolver
import smtplib
import random
import time
import json
import os
import sys
import queue
import threading
import logging
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, wait, FIRST_COMPLETED
import string

# ==================================================
# Logging (minimal, no sensitive content)
# ==================================================
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)

# ==================================================
# Global configuration (anonymous placeholders)
# ==================================================
CONFIG = {
    "sender_domains": ["example-sender1.test","example-sender2.test"],
    "sender_username": "noreply_security_test",
    "max_workers": 32,
    "dns_timeout": 10,
    "smtp_timeout": 15,
    "output_dir": "results",
    "result_file": f"results/results_{datetime.utcnow().strftime('%Y%m%d')}.jsonl",
    "pending_factor": 4,
    "queue_factor": 4,
}

# ==================================================
# Utility helpers
# ==================================================
def random_email(domain: str) -> str:
    token = "".join(random.choices(string.ascii_lowercase + string.digits, k=12))
    return f"{token}@{domain}"

# ==================================================
# Thread-safe DNS resolver
# ==================================================
class SafeResolver:
    def __init__(self):
        self.resolver = dns.resolver.Resolver()
        self.resolver.timeout = CONFIG["dns_timeout"]
        self.resolver.lifetime = CONFIG["dns_timeout"]
        self.lock = threading.Lock()

    def resolve(self, domain, rtype):
        try:
            with self.lock:
                ans = self.resolver.resolve(domain, rtype)
                if rtype == "MX":
                    return [r.exchange.to_text().rstrip(".") for r in ans]
                if rtype == "CNAME":
                    return [r.target.to_text().rstrip(".") for r in ans]
                return [r.to_text() for r in ans]
        except dns.resolver.NoAnswer:
            return []
        except dns.resolver.NXDOMAIN:
            return ["NXDOMAIN"]
        except Exception as e:
            return [f"ERROR:{type(e).__name__}"]

resolver = SafeResolver()

# ==================================================
# DNS query wrapper
# ==================================================
def query_dns(domain):
    return {
        "A": resolver.resolve(domain, "A"),
        "MX": resolver.resolve(domain, "MX"),
        "NS": resolver.resolve(domain, "NS"),
        "TXT": resolver.resolve(domain, "TXT"),
    }

# ==================================================
# SMTP probe (minimal interaction)
# ==================================================
def smtp_probe(mx_host, domain):
    result = {
        "mx": mx_host,
        "domain": domain,
        "timestamp": datetime.utcnow().isoformat(),
        "success": False,
        "steps": [],
        "error": "",
    }

    try:
        sender_domain = random.choice(CONFIG["sender_domains"])
        mail_from = f"<{CONFIG['sender_username']}@{sender_domain}>"
        rcpt = random_email(domain)

        start = time.time()
        with smtplib.SMTP(mx_host, 25, timeout=CONFIG["smtp_timeout"]) as smtp:
            code, msg = smtp.ehlo(sender_domain)
            result["steps"].append(("EHLO", code))

            code, msg = smtp.mail(mail_from)
            result["steps"].append(("MAIL", code))

            code, msg = smtp.rcpt(rcpt)
            result["steps"].append(("RCPT", code))

        result["success"] = True
        result["duration"] = round(time.time() - start, 3)

    except Exception as e:
        result["error"] = type(e).__name__

    return result

# ==================================================
# Worker logic (single record)
# ==================================================
def process_record(domain, cname, out_q):
    record = {
        "domain": domain,
        "cname": cname,
        "timestamp": datetime.utcnow().isoformat(),
        "dns": {},
        "cname_chain": [],
        "smtp_tests": [],
    }

    record["dns"]["domain"] = query_dns(domain)

    cname_target = resolver.resolve(domain, "CNAME")
    record["cname_chain"].append({
        "domain": domain,
        "cname_target": cname_target
    })

    mx_list = record["dns"]["domain"].get("MX", [])
    if mx_list:
        mx = random.choice(mx_list)
        record["smtp_tests"].append(smtp_probe(mx, domain))

    out_q.put(record)

# ==================================================
# Writer thread (single writer, jsonl)
# ==================================================
def writer_thread(q, output_file, stop_event):
    os.makedirs(os.path.dirname(output_file), exist_ok=True)
    with open(output_file, "a") as f:
        while not stop_event.is_set() or not q.empty():
            try:
                item = q.get(timeout=0.5)
            except queue.Empty:
                continue
            f.write(json.dumps(item, ensure_ascii=False) + "\n")
            q.task_done()

# ==================================================
# Main
# ==================================================
def main(input_txt):
    total = sum(1 for _ in open(input_txt, "r", encoding="utf-8"))
    logging.info(f"Total input lines: {total}")

    q = queue.Queue(maxsize=CONFIG["max_workers"] * CONFIG["queue_factor"])
    stop_event = threading.Event()

    writer = threading.Thread(
        target=writer_thread,
        args=(q, CONFIG["result_file"], stop_event),
        daemon=True
    )
    writer.start()

    pending = set()
    max_pending = CONFIG["max_workers"] * CONFIG["pending_factor"]

    with ThreadPoolExecutor(max_workers=CONFIG["max_workers"]) as exe:
        with open(input_txt, "r", encoding="utf-8") as fin:
            for line in fin:
                if not line.strip():
                    continue
                try:
                    domain, cname = line.strip().split(",")
                except ValueError:
                    continue

                fut = exe.submit(process_record, domain, cname, q)
                pending.add(fut)

                if len(pending) >= max_pending:
                    done, _ = wait(pending, return_when=FIRST_COMPLETED)
                    pending -= done

        if pending:
            wait(pending)

    q.join()
    stop_event.set()
    writer.join()

    logging.info(f"Results written to {CONFIG['result_file']}")

# ==================================================
if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(f"Usage: python {sys.argv[0]} input.txt")
        sys.exit(1)

    start = time.time()
    main(sys.argv[1])
    logging.info(f"Finished in {round(time.time() - start, 2)} seconds")
