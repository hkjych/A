#!/usr/bin/env python3
"""端口审计:clash.yaml / sing-box box.json 通吃,越界端口即非零退出。

背景:sing-box 的 server_port 是 uint16(1..65535),mihomo 的 port 是 int。
一条 port 越界的垃圾节点(例如 vmess port=114514)能让整份 box.json 在
`sing-box check` 时 FATAL:
    outbounds[57197].server_port: cannot unmarshal number 114514 into uint16
整份产物作废,而 run 仍然显示成功(只打了一条 ::warning::)。

用法:
  python scripts/audit_ports.py output/T/clash.yaml
  python scripts/audit_ports.py --strict output/aio-all/clash.yaml output/aio-all/box.json
  python scripts/audit_ports.py --strict output/aio-all/box.json   # CI 门禁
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


def audit_json(path):
    """box.json -> (条目数, [(index, type, tag, server_port), ...])"""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    outbounds = data.get("outbounds") or []
    bad = [
        (i, ob.get("type"), ob.get("tag"), ob.get("server_port"))
        for i, ob in enumerate(outbounds)
        if isinstance(ob, dict)
        and ob.get("type") not in SKIP_TYPES
        and bad_port(ob.get("server_port"))
    ]
    return len(outbounds), bad


def audit_yaml(path):
    """clash.yaml -> (节点数, [(index, type, name, port), ...])"""
    import yaml

    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    proxies = data.get("proxies") or []
    bad = [
        (i, p.get("type"), p.get("name"), p.get("port"))
        for i, p in enumerate(proxies)
        if isinstance(p, dict) and bad_port(p.get("port"))
    ]
    return len(proxies), bad


def main():
    ap = argparse.ArgumentParser(description="端口审计(1..65535)")
    ap.add_argument("paths", nargs="+", help="clash.yaml 或 box.json")
    ap.add_argument("--strict", action="store_true", help="发现越界端口即 exit 1")
    ap.add_argument("--limit", type=int, default=50, help="每份文件最多打印多少条")
    args = ap.parse_args()

    total_bad = 0
    for path in args.paths:
        try:
            if Path(path).suffix.lower() == ".json":
                count, bad = audit_json(path)
            else:
                count, bad = audit_yaml(path)
        except FileNotFoundError:
            print(f"[FAIL] 文件不存在: {path}")
            total_bad += 1
            continue
        except Exception as e:  # noqa: BLE001 - 解析失败同样算门禁失败
            print(f"[FAIL] {path} 解析失败: {e}")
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
