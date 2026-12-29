#!/usr/bin/env python3
"""Web access-log security analyzer.

Detects common attack patterns in Apache/Nginx combined logs:
SQL injection, XSS, path traversal, and brute-force login attempts.

Usage:
    python3 log_analyzer.py access.log
    python3 log_analyzer.py access.log --brute-threshold 20
"""
import argparse
import re
import sys
from collections import Counter, defaultdict

LOG_RE = re.compile(
    r'(?P<ip>\S+) \S+ \S+ \[[^\]]+\] "(?P<method>\S+) (?P<path>\S+)[^"]*" '
    r'(?P<status>\d{3}) \S+(?: "[^"]*" "(?P<ua>[^"]*)")?'
)

PATTERNS = {
    "SQL注入": re.compile(r"(union[\s+%20]+select|or[\s+%20]+1\s*=\s*1|'\s*or\s*'|sleep\s*\(|information_schema)", re.I),
    "XSS": re.compile(r"(<script|onerror\s*=|onload\s*=|javascript:)", re.I),
    "路径遍历": re.compile(r"(\.\./|\.\.\\|/etc/passwd|/etc/shadow)", re.I),
    "命令注入": re.compile(r"(;|\||&&|\$\()\s*(cat|ls|id|whoami|wget|curl)\b", re.I),
    "敏感文件探测": re.compile(r"(\.env|\.git/|\.sql$|wp-admin|phpmyadmin)", re.I),
}


def analyze(path: str, brute_threshold: int) -> None:
    hits: Counter = Counter()
    attackers: Counter = Counter()
    login_fails: Counter = Counter()
    examples: dict[str, list[str]] = defaultdict(list)
    total = parsed = 0

    with open(path, encoding="utf-8", errors="ignore") as f:
        for line in f:
            total += 1
            m = LOG_RE.search(line)
            if not m:
                continue
            parsed += 1
            ip, req_path, status = m.group("ip"), m.group("path"), m.group("status")
            for name, pattern in PATTERNS.items():
                if pattern.search(req_path):
                    hits[name] += 1
                    attackers[ip] += 1
                    if len(examples[name]) < 3:
                        examples[name].append(f"{ip} {req_path[:100]}")
            if "login" in req_path.lower() and status in ("401", "403"):
                login_fails[ip] += 1

    print(f"总行数 {total}，成功解析 {parsed}")
    print("\n== 攻击特征命中 ==")
    for name, count in hits.most_common():
        print(f"  {name}: {count}")
        for ex in examples[name]:
            print(f"    例: {ex}")
    print("\n== 疑似攻击源 IP (Top 10) ==")
    for ip, count in attackers.most_common(10):
        print(f"  {ip}: {count} 次")
    print(f"\n== 登录爆破嫌疑 (失败>={brute_threshold}) ==")
    suspects = [(ip, c) for ip, c in login_fails.items() if c >= brute_threshold]
    if suspects:
        for ip, count in sorted(suspects, key=lambda x: -x[1]):
            print(f"  {ip}: {count} 次登录失败")
    else:
        print("  无")


def main() -> int:
    parser = argparse.ArgumentParser(description="Web log security analyzer")
    parser.add_argument("logfile")
    parser.add_argument("--brute-threshold", type=int, default=20)
    args = parser.parse_args()
    analyze(args.logfile, args.brute_threshold)
    return 0


if __name__ == "__main__":
    sys.exit(main())
