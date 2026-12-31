#!/usr/bin/env python3
"""从 A 的 a.yaml 里抽出「优质节点 + 高速节点」，单独生成 X/x.yaml。

A 的节点名带着测速标记（见 test_nodes.py 的 tag_of）：
    [⚡12.3MB/s] ...   高速：测速 > --fast-threshold（默认 2.0 MB/s）
    [🏅2.1MB/s]  ...   优质：测速 >= --quality-min-speed（默认 1.0）且延迟 <= --quality-max-delay（默认 1500ms）
    [1.2MB/s]    ...   普通：只是可用，不进 X
    [未测速] / [测速失败]  本轮没测到速度，也不进 X

X = 高速 ∪ 优质（两组在 A 里互斥，所以不会重复）。分组仍然用
test_nodes.build_groups，节点名一个字符都不改，等于把 A 的一份「精品子集」
原样端出来；后面的 x.json（sing-box）与 x.txt（base64）都用 A 同一套转换脚本。

用法：
  python scripts/extract_best.py output/A/a.yaml -o output/X/x.yaml
  python scripts/extract_best.py output/A/a.yaml -o output/X/x.yaml --allow-empty
"""
from __future__ import annotations

import argparse
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import yload                                   # noqa: E402  快速 YAML 载入
import yaml                                    # noqa: E402
from sanitize import SafeDumper                # noqa: E402
from test_nodes import build_groups            # noqa: E402

FAST_MARK = "⚡"
QUALITY_MARK = "🏅"
# 只看名字开头的标记位：[⚡12.3MB/s] / [🏅2.1MB/s]；节点原名里就算带 ⚡ 也不算
TAG_RE = re.compile(r"^\[(⚡|🏅)")

# A 里原本的这些顶层键直接照抄；缺了就用默认值
TOP_KEYS = ("mixed-port", "allow-lan", "mode", "log-level", "ipv6", "external-controller")
DEFAULT_RULES = ["GEOIP,CN,🇨🇳 国内直连", "MATCH,🔰 总模式"]


def pick_best(doc):
    """返回 (picked, fast_names, quality_names)。"""
    picked, fast_names, quality_names = [], [], []
    for p in doc.get("proxies") or []:
        if not isinstance(p, dict):
            continue
        name = str(p.get("name") or "")
        m = TAG_RE.match(name)
        if not m:
            continue
        picked.append(p)
        (fast_names if m.group(1) == FAST_MARK else quality_names).append(name)
    return picked, fast_names, quality_names


def main(argv=None):
    ap = argparse.ArgumentParser(description="从 A/a.yaml 抽出优质+高速节点生成 X/x.yaml")
    ap.add_argument("src", help="A 的 a.yaml")
    ap.add_argument("-o", "--output", required=True, help="输出 X/x.yaml")
    ap.add_argument("--allow-empty", action="store_true",
                    help="一个都没抽到也照样写出空壳（默认视为异常，退出码 4）")
    args = ap.parse_args(argv)

    if not os.path.exists(args.src):
        print(f"[SKIP] {args.src} 不存在", file=sys.stderr)
        return 2

    with open(args.src, encoding="utf-8") as f:
        doc = yload.load(f) or {}
    if not isinstance(doc, dict):
        print(f"[ERR] {args.src} 不是预期的 clash 配置（顶层不是映射）", file=sys.stderr)
        return 2

    picked, fast_names, quality_names = pick_best(doc)
    total = len(doc.get("proxies") or [])
    if not picked and not args.allow_empty:
        print(f"[SKIP] {args.src} 里没有 ⚡/🏅 标记的节点（共 {total} 个），保留上一版",
              file=sys.stderr)
        return 4

    out = {k: doc[k] for k in TOP_KEYS if k in doc}
    out.setdefault("mixed-port", 7890)
    out.setdefault("allow-lan", False)
    out.setdefault("mode", "rule")
    out.setdefault("log-level", "info")
    out.setdefault("ipv6", False)
    out.setdefault("external-controller", "127.0.0.1:9090")
    out["proxies"] = picked
    out["proxy-groups"] = build_groups(
        [str(p["name"]) for p in picked],
        fast_names=fast_names,
        quality_names=quality_names,
    )
    out["rules"] = doc.get("rules") or DEFAULT_RULES

    dst = args.output
    os.makedirs(os.path.dirname(dst) or ".", exist_ok=True)
    tmp = dst + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        yaml.dump(out, f, Dumper=SafeDumper, allow_unicode=True,
                  default_flow_style=False, sort_keys=False)
    os.replace(tmp, dst)

    # 节点数记进统计（结果汇总 / Telegram 通知直接读）
    try:
        import stats as _eta_stats
        _eta_stats.record(dst, len(picked), kind="clash")
    except Exception:
        pass

    print(f"[OK] {dst}: {len(picked)} 个节点 "
          f"(⚡高速 {len(fast_names)} + 🏅优质 {len(quality_names)}，来自 {total} 个) "
          f"· {os.path.getsize(dst) / 1024 / 1024:.2f} MB")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
