#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Anonymous domain resolution & reachability testing tool.

Input : TXT file, one record per line: domain,cname
Output: JSONL file, one test result per line

This code is anonymized for public release and does not embed
provider-specific fingerprints or private identifiers.
"""

import dns.resolver
import time
from datetime import datetime
import logging
import json
import os
from concurrent.futures import ThreadPoolExecutor, wait, FIRST_COMPLETED
import threading
import sys
import queue
import requests
import urllib3

# ==========================
# Disable HTTPS warnings
# ==========================
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ==========================
# Logging (anonymous)
# ==========================
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s",
)

# ==========================
# Global configuration
# ==========================
CONFIG = {
    "max_workers": 40,
    "dns_timeout": 10,
    "http_timeout": 10,
    "output_dir": "results",
    "result_file": f"results/results_{datetime.utcnow().strftime('%Y%m%d')}.jsonl",
    "pending_factor": 4,
    "results_queue_factor": 4,
    "max_redirects": 10,
}

# ==========================
# Thread-safe DNS resolver
# ==========================
class ThreadSafeResolver:
    def __init__(self):
        self.resolver = dns.resolver.Resolver()
        self.resolver.timeout = CONFIG["dns_timeout"]
        self.resolver.lifetime = CONFIG["dns_timeout"]
        self.lock = threading.Lock()

    def resolve(self, name, rtype):
        try:
            with self.lock:
                answers = self.resolver.resolve(name, rtype)
                if rtype == "CNAME":
                    return [r.target.to_text().rstrip(".") for r in answers]
                return [r.to_text() for r in answers]
        except dns.resolver.NoAnswer:
            return []
        except dns.resolver.NXDOMAIN:
            return ["NXDOMAIN"]
        except Exception as e:
            return [f"ERROR: {e}"]

dns_resolver = ThreadSafeResolver()

# ==========================
# HTTP reachability test
# ==========================
def http_test(domain):
    result = {
        "timestamp": datetime.utcnow().isoformat(),
        "success": False,
        "scheme": "",
        "status_code": None,
        "final_url": "",
        "redirect_chain": [],
        "error": "",
    }

    headers = {
        "User-Agent": "Mozilla/5.0",
        "Accept": "*/*",
        "Connection": "close",
    }

    session = requests.Session()
    session.headers.update(headers)
    session.max_redirects = CONFIG["max_redirects"]

    for scheme in ("https", "http"):
        try:
            resp = session.get(
                f"{scheme}://{domain}/",
                timeout=CONFIG["http_timeout"],
                allow_redirects=True,
                verify=False,
            )
            result.update({
                "success": True,
                "scheme": scheme,
                "status_code": resp.status_code,
                "final_url": resp.url,
                "redirect_chain": [
                    {"status_code": r.status_code, "url": r.url}
                    for r in resp.history
                ],
            })
            return result
        except requests.exceptions.RequestException as e:
            result["error"] = str(e)

    return result

# ==========================
# Per-record processing
# ==========================
def process_record(domain, cname, q):
    record = {
        "domain": domain,
        "input_cname": cname,
        "timestamp": datetime.utcnow().isoformat(),
        "dns": {
            "domain": {
                "CNAME": [],
                "A": [],
            },
            "input_cname": {
                "CNAME": [],
            },
        },
        "http_test": {},
    }

    # ---- Domain DNS ----
    record["dns"]["domain"]["CNAME"] = dns_resolver.resolve(domain, "CNAME")
    record["dns"]["domain"]["A"] = dns_resolver.resolve(domain, "A")

    record["http_test"]["domain"] = http_test(domain)

    # ---- Input CNAME ----
    if cname:
        record["dns"]["input_cname"]["CNAME"] = dns_resolver.resolve(cname, "CNAME")
        record["http_test"]["input_cname"] = http_test(cname)

    q.put(record)

# ==========================
# Writer thread
# ==========================
def writer_thread(q, output, total, counter, stop_event):
    os.makedirs(os.path.dirname(output), exist_ok=True)
    with open(output, "a") as f:
        while not stop_event.is_set() or not q.empty():
            try:
                item = q.get(timeout=0.5)
            except queue.Empty:
                continue
            f.write(json.dumps(item, ensure_ascii=False) + "\n")
            f.flush()
            with counter["lock"]:
                counter["count"] += 1
                print(f"\rProgress: {counter['count']}/{total}", end="")
            q.task_done()
    print()

# ==========================
# Main controller
# ==========================
def main(input_txt):
    with open(input_txt) as f:
        lines = [l.strip() for l in f if l.strip()]

    total = len(lines)
    logging.info(f"Total records: {total}")

    q = queue.Queue(CONFIG["max_workers"] * CONFIG["results_queue_factor"])
    counter = {"count": 0, "lock": threading.Lock()}
    stop_event = threading.Event()

    writer = threading.Thread(
        target=writer_thread,
        args=(q, CONFIG["result_file"], total, counter, stop_event),
        daemon=True,
    )
    writer.start()

    pending = set()
    max_pending = CONFIG["max_workers"] * CONFIG["pending_factor"]

    with ThreadPoolExecutor(CONFIG["max_workers"]) as executor:
        for line in lines:
            parts = line.split(",", 1)
            domain = parts[0].strip()
            cname = parts[1].strip() if len(parts) == 2 else ""

            fut = executor.submit(process_record, domain, cname, q)
            pending.add(fut)

            if len(pending) >= max_pending:
                done, _ = wait(pending, return_when=FIRST_COMPLETED)
                pending -= done

        if pending:
            wait(pending)

    q.join()
    stop_event.set()
    writer.join()

# ==========================
# Entry
# ==========================
if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(f"Usage: python {sys.argv[0]} input.txt")
        sys.exit(1)

    os.makedirs(CONFIG["output_dir"], exist_ok=True)
    if os.path.exists(CONFIG["result_file"]):
        os.remove(CONFIG["result_file"])

    start = time.time()
    main(sys.argv[1])
    logging.info(f"Completed in {round(time.time() - start, 2)} seconds")
    print(f"\nResults saved to: {CONFIG['result_file']}")
