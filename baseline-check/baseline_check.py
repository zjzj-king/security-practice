#!/usr/bin/env python3
"""Linux security baseline checker (等保2.0 风格基线核查).

Read-only checks mapped to GB/T 22239-2019 identity-authentication and
access-control requirements. Outputs a Markdown report.

Usage:
    python3 baseline_check.py                # print report
    python3 baseline_check.py -o report.md   # save report
"""
import argparse
import os
import re
import sys


def read(path: str) -> str:
    try:
        with open(path, encoding="utf-8", errors="ignore") as f:
            return f.read()
    except OSError:
        return ""


def check(name: str, ok: bool, detail: str, advice: str) -> dict:
    return {"name": name, "ok": ok, "detail": detail, "advice": advice}


def run_checks() -> list[dict]:
    results = []

    # 1. SSH root 登录
    sshd = read("/etc/ssh/sshd_config")
    m = re.search(r"^\s*PermitRootLogin\s+(\S+)", sshd, re.M)
    val = m.group(1) if m else "未配置(默认prohibit-password)"
    results.append(check("SSH禁止root直接登录", "prohibit-password" in val or val == "no",
                         f"PermitRootLogin={val}", "设置为 no，使用普通用户+sudo"))

    # 2. SSH 密码登录
    m = re.search(r"^\s*PasswordAuthentication\s+(\S+)", sshd, re.M)
    val = m.group(1) if m else "未配置(默认yes)"
    results.append(check("SSH优先密钥登录", val == "no",
                         f"PasswordAuthentication={val}", "生产环境建议关闭密码登录，改用密钥"))

    # 3. 密码复杂度
    pwquality = read("/etc/security/pwquality.conf")
    m = re.search(r"^\s*minlen\s*=\s*(\d+)", pwquality, re.M)
    minlen = int(m.group(1)) if m else 0
    results.append(check("密码最小长度>=8", minlen >= 8,
                         f"minlen={minlen or '未配置'}", "pwquality.conf 设置 minlen=8 并启用复杂度要求"))

    # 4. 密码有效期
    login_defs = read("/etc/login.defs")
    m = re.search(r"^\s*PASS_MAX_DAYS\s+(\d+)", login_defs, re.M)
    max_days = int(m.group(1)) if m else 99999
    results.append(check("密码有效期<=90天", max_days <= 90,
                         f"PASS_MAX_DAYS={max_days}", "login.defs 设置 PASS_MAX_DAYS 90"))

    # 5. 空口令账号
    shadow = read("/etc/shadow")
    empty = [ln.split(":")[0] for ln in shadow.splitlines()
             if len(ln.split(":")) > 1 and ln.split(":")[1] == ""]
    results.append(check("无空口令账号", not empty,
                         f"空口令账号: {empty or '无'}（无权限读shadow时为空）",
                         "锁定或删除空口令账号"))

    # 6. UID=0 账号
    passwd = read("/etc/passwd")
    uid0 = [ln.split(":")[0] for ln in passwd.splitlines()
            if len(ln.split(":")) > 2 and ln.split(":")[2] == "0"]
    results.append(check("仅root为UID 0", uid0 == ["root"],
                         f"UID0账号: {uid0}", "删除多余UID0账号"))

    # 7. 关键文件权限
    for path, want in [("/etc/shadow", 0o640), ("/etc/passwd", 0o644)]:
        try:
            mode = os.stat(path).st_mode & 0o777
            results.append(check(f"{path} 权限", mode <= want,
                                 f"当前 {oct(mode)}，期望 <={oct(want)}",
                                 f"chmod {oct(want)[2:]} {path}"))
        except OSError as e:
            results.append(check(f"{path} 权限", False, str(e), "检查文件是否存在"))

    # 8. 防火墙
    fw = any(os.path.exists(p) for p in ("/usr/sbin/ufw", "/usr/sbin/iptables",
                                         "/usr/sbin/nft", "/usr/bin/firewall-cmd"))
    results.append(check("主机防火墙工具存在", fw,
                         "已安装" if fw else "未检测到",
                         "安装并启用 ufw/firewalld，按最小化开放端口"))

    return results


def render(results: list[dict]) -> str:
    passed = sum(1 for r in results if r["ok"])
    lines = ["# Linux 安全基线核查报告", "",
             f"通过 {passed}/{len(results)} 项", "",
             "| 检查项 | 结果 | 详情 | 整改建议 |",
             "|---|---|---|---|"]
    for r in results:
        lines.append(f"| {r['name']} | {'✅通过' if r['ok'] else '❌不通过'} "
                     f"| {r['detail']} | {r['advice']} |")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Linux baseline checker")
    parser.add_argument("-o", "--output", help="save Markdown report to file")
    args = parser.parse_args()
    report = render(run_checks())
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(report + "\n")
        print(f"报告已保存: {args.output}")
    else:
        print(report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
