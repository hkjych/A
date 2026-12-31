#!/usr/bin/env python3
"""产物统计簿记:生成 a.yaml / a.json / a.txt（X 的 x.*、其它来源的 clash.yaml 等同理）的脚本顺手把「节点数」写进
一个 JSON,供后面的「结果汇总」与「Telegram 通知」直接读取。

为什么要它:T/clash.yaml 现在有 7.8 万节点 / 19 MB,汇总步骤和通知步骤各用
PyYAML 全量解析一遍,单次就要 40 秒上下(两遍 80 秒),而节点数在生成时本来
就已经知道了。这里只做「记一笔 + 读一笔」,不再重复解析。

用法(脚本内部,环境变量 STATS_FILE 指向落盘位置):
    import stats
    stats.record("output/A/a.yaml", 3124, kind="clash")

命令行(调试用):
    python scripts/stats.py show                  # 打印当前统计
    python scripts/stats.py count <文件>           # 快速数一份 clash.yaml 的节点数
    python scripts/stats.py promote <旧> <新>      # 临时文件改名后把统计搬过去

约定:
  - 任何错误都只吞掉不抛(统计是旁路,不能影响主流程);
  - 同一个文件重复记录时以后写的为准(同名覆盖);
  - 键统一成相对仓库根的正斜杠路径,如 "output/A/a.yaml"。
"""
from __future__ import annotations

import json
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_FILE = os.path.join(ROOT, ".cache", "stats.json")


def stats_file() -> str:
    return os.environ.get("STATS_FILE") or DEFAULT_FILE


def rel(path: str) -> str:
    """统一成相对仓库根、正斜杠的键;不在仓库里就保留绝对路径。"""
    p = os.path.abspath(path)
    try:
        r = os.path.relpath(p, ROOT)
    except ValueError:            # 跨盘符(Windows)时 relpath 会抛
        return p.replace("\\", "/")
    if r.startswith(".."):        # 仓库外的临时文件,别写成 ../../
        return p.replace("\\", "/")
    return r.replace("\\", "/")


def load(path: str | None = None) -> dict:
    path = path or stats_file()
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save(target: str, data: dict) -> bool:
    """原子写回 stats.json。"""
    try:
        os.makedirs(os.path.dirname(target) or ".", exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(target) or ".", prefix=".stats-")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, sort_keys=True, indent=1)
        os.replace(tmp, target)
        return True
    except Exception:
        return False


def record(path: str, count: int, kind: str = "", **extra) -> bool:
    """记下「某产物有多少个节点」。永不抛异常,失败返回 False。"""
    try:
        count = int(count)
    except Exception:
        return False
    target = stats_file()
    try:
        entry = {"count": count, "size": os.path.getsize(path), "kind": kind or ""}
        entry.update(extra)
        data = load(target)
        data[rel(path)] = entry
        return _save(target, data)
    except Exception:
        return False


def promote(src: str, dst: str) -> bool:
    """把临时文件的统计改挂到最终文件名上。

    workflow 里 sing-box 的 a.json / x.json / box.json 先写 <dst>.tmp 过端口
    审计与 sing-box check,通过后才 mv 成 <dst>;生成脚本记的是 .tmp 这个键,
    汇总/通知去查 <dst> 就查不到(只能走兜底解析)。校验通过后调一次 promote 搬过去。
    没有 src 的记录时返回 False(不新建空条目)。
    """
    try:
        target = stats_file()
        data = load(target)
        entry = data.pop(rel(src), None)
        if entry is None:
            return False
        data[rel(dst)] = entry
        return _save(target, data)
    except Exception:
        return False


def count_of(path: str) -> int | None:
    """从统计里取节点数;没有记录就返回 None。"""
    entry = load().get(rel(path))
    if isinstance(entry, dict):
        n = entry.get("count")
        if isinstance(n, int):
            return n
    return None


def fast_count(path: str, kind: str = "clash") -> int | None:
    """兜底:不整份解析 YAML,只按行扫 proxies 段数条目(约 0.1 秒/19MB)。

    只认本项目 sanitize.py 写出来的块状格式:
        proxies:
        - name: ...
          字段: ...
    遇到 proxies 段结束(下一个顶格键)就停;格式认不出返回 None。
    """
    if kind not in ("clash", ""):
        return None
    try:
        n, inside = 0, False
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                if not inside:
                    if line.rstrip() == "proxies:":
                        inside = True
                    continue
                if line.startswith("- "):
                    n += 1
                elif line[:1] in (" ", "\t", "\n", "\r"):
                    continue
                elif line.startswith("-"):
                    continue
                else:
                    break        # 顶格且不是列表项 = 下一个顶层键
        return n if inside else None
    except Exception:
        return None


def main() -> int:
    ap_argv = sys.argv[1:]
    if not ap_argv or ap_argv[0] in ("-h", "--help", "show"):
        data = load()
        if not data:
            print(f"(空) {stats_file()}")
            return 0
        print(stats_file())
        for k in sorted(data):
            e = data[k]
            print(f"  {k:38s} {e.get('count'):>7} 个  "
                  f"{e.get('size', 0) / 1048576:5.2f} MB  {e.get('kind', '')}")
        return 0
    if ap_argv[0] == "count" and len(ap_argv) > 1:
        print(fast_count(ap_argv[1]))
        return 0
    if ap_argv[0] == "promote" and len(ap_argv) > 2:
        return 0 if promote(ap_argv[1], ap_argv[2]) else 1
    print(__doc__)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
