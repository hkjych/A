#!/usr/bin/env python3
"""端口审计:clash.yaml / sing-box box.json 通吃,越界端口即非零退出。

背景:sing-box 的 server_port 是 uint16(1..65535),mihomo 的 port 是 int。
一条 port 越界的垃圾节点(例如 vmess port=114514)能让整份 box.json 在
`sing-box check` 时 FATAL:
    outbounds[57197].server_port: cannot unmarshal number 114514 into uint16

注意:按**内容**判断格式,不看后缀 —— 生成中的 `box.json.tmp` 也是 JSON,
按后缀会误当 YAML 解析,结果 entries=0 假通过。

用法:
  python scripts/audit_ports.py output/T/clash.yaml
  python scripts/audit_ports.py --strict output/aio-all/clash.yaml output/aio-all/box.json
  python scripts/audit_ports.py --strict output/aio-all/box.json.tmp   # CI 门禁
"""
import argparse
import json
import sys
from pathlib import Path

from sanitize import PORT_MAX, PORT_MIN, parse_port

# 这些出站由 sing-box 内置,没有 server_port
SKIP_TYPES = {"direct", "block", "dns"}


def bad_port(value):
    port = parse_port(value)
    return port is None or not (PORT_MIN <= port <= PORT_MAX)


def audit_json(data):
    """box.json -> (条目数, [(index, type, tag, server_port), ...])"""
    outbounds = data.get("outbounds")
    if not isinstance(outbounds, list):
        raise ValueError("JSON 里没有 outbounds 列表")
    bad = [
        (i, ob.get("type"), ob.get("tag"), ob.get("server_port"))
        for i, ob in enumerate(outbounds)
        if isinstance(ob, dict)
        and ob.get("type") not in SKIP_TYPES
        and bad_port(ob.get("server_port"))
    ]
    return len(outbounds), bad


def audit_yaml(data):
    """clash.yaml -> (节点数, [(index, type, name, port), ...])"""
    proxies = data.get("proxies")
    if not isinstance(proxies, list):
        raise ValueError("YAML 里没有 proxies 列表")
    bad = [
        (i, p.get("type"), p.get("name"), p.get("port"))
        for i, p in enumerate(proxies)
        if isinstance(p, dict) and bad_port(p.get("port"))
    ]
    return len(proxies), bad


def audit_file(path):
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    if not text.strip():
        raise ValueError("文件为空")
    if text.lstrip().startswith(("{", "[")):
        return audit_json(json.loads(text))
    import yaml

    return audit_yaml(yaml.safe_load(text) or {})


def main():
    ap = argparse.ArgumentParser(description="端口审计(1..65535)")
    ap.add_argument("paths", nargs="+", help="clash.yaml / box.json / box.json.tmp")
    ap.add_argument("--strict", action="store_true", help="发现越界端口即 exit 1")
    ap.add_argument("--limit", type=int, default=50, help="每份文件最多打印多少条")
    args = ap.parse_args()

    total_bad = 0
    for path in args.paths:
        try:
            count, bad = audit_file(path)
        except FileNotFoundError:
            print(f"[FAIL] 文件不存在: {path}")
            total_bad += 1
            continue
        except Exception as e:  # noqa: BLE001 - 解析失败/结构不对同样算门禁失败
            print(f"[FAIL] {path} 无法审计: {e}")
            total_bad += 1
            continue

        total_bad += len(bad)
        print(f"{path}: entries={count} invalid_port={len(bad)}")
        for idx, ptype, tag, port in bad[:args.limit]:
            print(f"  idx={idx} type={ptype} tag={tag!r} port={port!r}")
        if len(bad) > args.limit:
            print(f"  ... 还有 {len(bad) - args.limit} 条")

    if args.strict and total_bad:
        print(f"[FAIL] 共 {total_bad} 处端口非法(必须在 {PORT_MIN}..{PORT_MAX})")
        return 1
    print("[OK] 端口全部合法" if not total_bad else f"[WARN] {total_bad} 处端口非法")
    return 0


if __name__ == "__main__":
    sys.exit(main())
