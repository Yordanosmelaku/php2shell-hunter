#!/usr/bin/env python3
"""PHP2Shell Hunter - look for signs of CVE-2026-109618 / CVE-2026-109619 exploitation in PHP servers.

One signal alone is weak, so the tool combines four: web access logs, PHP error logs,
process events and persistence files in the web root.
"""
import argparse
import json
import re
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path

FIXED = {(8, 5): 12, (8, 4): 27, (8, 3): 36, (8, 2): 35}
ACCESS = re.compile(r'(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+)[^"]*" (\d{3})')
MEMORY = re.compile(r"Allowed memory size of \d+ bytes exhausted")
CRASH = re.compile(r"exited on signal 11|exit signal Segmentation fault")
PHP_PARENTS = {"php-fpm", "php-cgi", "apache2", "httpd", "lsphp", "frankenphp"}
CHILDREN = {"sh", "bash", "dash", "python", "python3", "perl", "curl", "wget", "nc", "ncat", "whoami", "id", "uname"}
REVERSE_SHELL = re.compile(r"/dev/tcp/|\bmkfifo\b|fsockopen|bash -i")


def finding(severity, signal, detail):
    return {"severity": severity, "signal": signal, "detail": detail}


def check_version(version):
    """Return (status, message). Distros backport fixes, so 'vulnerable' means 'check the package changelog'."""
    m = re.match(r"(\d+)\.(\d+)\.(\d+)", version)
    if not m:
        return "unknown", f"cannot read version {version!r}"
    major, minor, patch = map(int, m.groups())
    if (major, minor) in FIXED:
        fixed = FIXED[(major, minor)]
        if patch >= fixed:
            return "fixed", f"PHP {version} includes the fix"
        return "vulnerable", f"PHP {version}: upgrade to {major}.{minor}.{fixed} or later"
    if (major, minor) < (8, 2):
        return "vulnerable", f"PHP {version} is end of life with no official fixed release: upgrade or use a vendor backport"
    return "unknown", f"PHP {version} is newer than this tool's table: check the PHP advisory"


def scan_access(lines, threshold=5, window=10):
    """Burst of 5xx answers to POST requests from one IP, worse when followed by a 200."""
    by_ip, out = defaultdict(list), []
    for line in lines:
        m = ACCESS.match(line)
        if m and m[3] == "POST":
            by_ip[m[1]].append((datetime.strptime(m[2], "%d/%b/%Y:%H:%M:%S %z"), int(m[5])))
    for ip, events in by_ip.items():
        events.sort()
        errors = [t for t, status in events if status >= 500]
        for i in range(len(errors) - threshold + 1):
            last = errors[i + threshold - 1]
            if last - errors[i] <= timedelta(minutes=window):
                success = any(s == 200 and last <= t <= last + timedelta(minutes=window) for t, s in events)
                out.append(finding("high" if success else "medium", "post_5xx_burst",
                                   f"{ip}: {len(errors)} POST requests ended in 5xx"
                                   + (", then a 200" if success else "")))
                break
    return out


def scan_errors(lines):
    lines = list(lines)
    memory, crashes = sum(bool(MEMORY.search(x)) for x in lines), sum(bool(CRASH.search(x)) for x in lines)
    if memory and crashes:
        return [finding("high", "oom_and_crash", f"{memory} memory exhaustion errors and {crashes} worker crashes")]
    if crashes:
        return [finding("medium", "worker_crash", f"{crashes} PHP worker crashes (signal 11)")]
    return [finding("low", "memory_exhausted", f"{memory} memory exhaustion errors")] if memory else []


def scan_processes(lines):
    """JSON lines with parent, process and command_line. PHP-FPM workers normally have no children."""
    out = []
    for line in filter(str.strip, lines):
        e = json.loads(line)
        parent = re.sub(r"[\d.]+$", "", Path(e.get("parent", "")).name)
        cmd = e.get("command_line", "")
        if parent in PHP_PARENTS and (Path(e.get("process", "")).name in CHILDREN or REVERSE_SHELL.search(cmd)):
            out.append(finding("critical", "php_spawned_process", f"{e['parent']} started: {cmd}"))
    return out


def scan_webroot(root):
    out = []
    for path in Path(root).rglob("*"):
        if not path.is_file():
            continue
        if path.name == ".user.ini" and "auto_prepend_file" in path.read_text(errors="replace"):
            out.append(finding("high", "auto_prepend_file", str(path)))
        elif path.name.startswith(".") and path.suffix.lower() in {".php", ".phtml", ".phar"}:
            out.append(finding("high", "hidden_php_file", str(path)))
    return out


def verdict(findings):
    signals, levels = {f["signal"] for f in findings}, {f["severity"] for f in findings}
    if "critical" in levels or ("high" in levels and len(signals) >= 3):
        return "LIKELY COMPROMISE: isolate the host and start incident response"
    if "high" in levels or len(signals) >= 2:
        return "SUSPICIOUS: investigate this host"
    return "WEAK SIGNALS ONLY: review" if findings else "NO SIGNALS FOUND (this does not prove the host is safe)"


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--access", help="Apache or Nginx access log (combined format)")
    p.add_argument("--errors", help="PHP-FPM or Apache error log")
    p.add_argument("--processes", help="process events as JSON lines")
    p.add_argument("--webroot", help="web root folder to check for persistence files")
    p.add_argument("--php-version", help="for example 8.3.30")
    p.add_argument("--threshold", type=int, default=5, help="5xx responses in 10 minutes (default 5)")
    a = p.parse_args()
    found = []
    if a.php_version:
        status, message = check_version(a.php_version)
        print(f"[VERSION] {status.upper()}: {message}")
    if a.access:
        with open(a.access, errors="replace") as f:
            found += scan_access(f, a.threshold)
    if a.errors:
        with open(a.errors, errors="replace") as f:
            found += scan_errors(f)
    if a.processes:
        with open(a.processes) as f:
            found += scan_processes(f)
    if a.webroot:
        found += scan_webroot(a.webroot)
    for f in found:
        print(f"[{f['severity'].upper()}] {f['signal']}: {f['detail']}")
    if a.access or a.errors or a.processes or a.webroot:
        print(f"Verdict: {verdict(found)}")


if __name__ == "__main__":
    main()
