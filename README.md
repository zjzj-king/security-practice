# 信息安全实操项目集

2027届信息安全专科学生的个人实操练习，围绕等保测评助理 / 安全服务 / 安全运维岗位的实际工作内容。

## 项目

### 1. Linux 安全基线核查工具 (`baseline-check/`)
对照等保2.0（GB/T 22239-2019）身份鉴别、访问控制要求，自动核查 SSH 配置、密码策略、空口令账号、UID 0 账号、关键文件权限、主机防火墙，输出 Markdown 整改报告。
```bash
python3 baseline-check/baseline_check.py -o report.md
```

### 2. Web 日志安全分析工具 (`log-analyzer/`)
解析 Nginx/Apache 访问日志，识别 SQL 注入、XSS、路径遍历、命令注入、敏感文件探测与登录爆破，输出攻击源 IP 统计。
```bash
python3 log-analyzer/log_analyzer.py access.log
```

### 3. TCP 端口扫描器 (`port-scanner/`)
多线程 TCP 连接扫描 + Banner 抓取，用于资产梳理与暴露面排查（仅限授权测试）。
```bash
python3 port-scanner/port_scanner.py 127.0.0.1
```

## 说明
- 全部使用 Python 标准库，无第三方依赖
- 仅用于授权环境的安全测试与学习
