#!/usr/bin/env python3
"""校验 output/ 目录与 sources.py 来源清单一致,防止再出现"孤儿来源目录"。

  * output/<name>/ 必须能在 SOURCES 里找到(只有 output/A、output/X 例外);
  * 已下线来源(RETIRED)保留旧目录不删,只告警,不影响构建;
  * 每个来源都应有已发布的 clash.yaml,缺失只告警(v1 可自动重建);
  * A 的产物叫 a.yaml / a.json / a.txt,X 叫 x.yaml / x.json / x.txt,都不在来源清单里
    (由 workflow 各自步骤校验,这里只管目录归属)。

用法:
  python scripts/check_sources.py
"""
import os
import sys

from sources import SOURCES

ALLOWED_EXTRA = {"A", "X"}   # A=精选；X=A 里的优质+高速子集（由 A 派生，不是抓取来源）
# 已下线/改名的来源:目录里还留着上一版 clash.yaml(老订阅链接仍可用),但不再抓取。
# 想彻底清掉就 git rm 掉目录,再把名字从这里删掉。
RETIRED = {"shaoyouvip", "anzm"}
OUTPUT = "output"


def main():
    if not os.path.isdir(OUTPUT):
        raise SystemExit(f"[FAIL] 找不到 {OUTPUT}/ 目录")
    dirs = sorted(d for d in os.listdir(OUTPUT) if os.path.isdir(os.path.join(OUTPUT, d)))

    orphans = [d for d in dirs if d not in SOURCES and d not in ALLOWED_EXTRA and d not in RETIRED]
    retired = [d for d in dirs if d in RETIRED and d not in SOURCES]
    unknown_src = []
    missing = []
    for name in SOURCES:
        p = os.path.join(OUTPUT, name, "clash.yaml")
        if not os.path.isfile(p):
            missing.append(name)

    print(f"来源目录 {len(dirs)} 个: {dirs}")
    print(f"sources.py 来源 {len(SOURCES)} 个: {sorted(SOURCES)}")
    if retired:
        print(f"[WARN] 已下线来源(保留旧文件,不再更新): {retired}")
    if unknown_src:
        print(f"[WARN] 清单里没有对应抓取方式的来源: {unknown_src}")
    if missing:
        print(f"[WARN] 尚未发布 clash.yaml 的来源: {missing}")
    if orphans:
        print(f"[FAIL] 孤儿目录(不在 SOURCES 中): {orphans}")
        print("       请删除该目录,或在 sources.py 中登记来源。")
        return 1
    print("[OK] output/ 与来源清单一致")
    return 0


if __name__ == "__main__":
    sys.exit(main())
