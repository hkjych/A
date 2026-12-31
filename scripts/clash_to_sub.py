#!/usr/bin/env python3
"""把 clash.yaml 里的节点翻成分享链接订阅（base64 URI 列表）。

输出格式与常见客户端导出的订阅一致：一行一个分享链接（ss / vmess / vless /
trojan / hysteria2 / tuic / anytls / http / socks5），节点名放在 # 后并按
percent-encoding 编码；整份再 base64（标准字母表、不带换行、末尾无 padding
以外的换行），可直接当订阅地址用。

用法:
  python scripts/clash_to_sub.py output/A/a.yaml -o output/A/a.txt
  python scripts/clash_to_sub.py output/X/x.yaml -o output/X/x.txt
  python scripts/clash_to_sub.py output/A/a.yaml -o plain.txt --plain
"""

from __future__ import annotations

import argparse
import base64
import json
import sys
import urllib.parse

import yload

SKIP_TYPES = ("ssr", "hysteria")  # ssr/hysteria v1 的链接格式各家不一，不生成


def _b64(s: str) -> str:
    return base64.b64encode(s.encode()).decode()


def _b64url_nopad(s: str) -> str:
    return base64.urlsafe_b64encode(s.encode()).decode().rstrip("=")


def _q(name: str) -> str:
    return urllib.parse.quote(name, safe="")


def _get_ws(p: dict) -> tuple[str, str]:
    """返回 (host, path)，兼容 ws-opts 与旧的 ws-headers / ws-path。"""
    host = path = ""
    opts = p.get("ws-opts") or {}
    if isinstance(opts, dict):
        path = str(opts.get("path") or "")
        headers = opts.get("headers") or {}
        if isinstance(headers, dict):
            host = str(headers.get("Host") or headers.get("host") or "")
    if not path:
        path = str(p.get("ws-path") or "")
    if not host:
        legacy = p.get("ws-headers") or {}
        if isinstance(legacy, dict):
            host = str(legacy.get("Host") or legacy.get("host") or "")
    return host, path


def _query(pairs: list[tuple[str, object]]) -> str:
    out = []
    for k, v in pairs:
        if v is None or v == "" or v is False:
            continue
        if isinstance(v, (list, tuple)):
            v = ",".join(str(x) for x in v)
        out.append(f"{k}={urllib.parse.quote(str(v), safe=',:/?&=%')}")
    return "&".join(out)


def _sni(p: dict) -> str:
    return str(p.get("servername") or p.get("sni") or "")


def _tls_mode(p: dict) -> str:
    if p.get("reality-opts"):
        return "reality"
    return "tls" if p.get("tls") else "none"


def _alpn(p: dict):
    a = p.get("alpn")
    return a if isinstance(a, (list, tuple)) and a else None


def ss(p: dict) -> str:
    userinfo = _b64url_nopad(f"{p.get('cipher', '')}:{p.get('password', '')}")
    return f"ss://{userinfo}@{p['server']}:{p['port']}#{_q(p['name'])}"


def vmess(p: dict) -> str:
    host, path = _get_ws(p)
    grpc = (p.get("grpc-opts") or {}).get("grpc-service-name", "")
    net = str(p.get("network") or "tcp")
    obj = {
        "v": "2",
        "ps": p["name"],
        "add": p["server"],
        "port": str(p["port"]),
        "id": p.get("uuid", ""),
        "aid": str(p.get("alterId", 0) or 0),
        "scy": p.get("cipher") or "auto",
        "net": net,
        "type": "none",
        "host": host,
        "path": grpc if net == "grpc" else path,
        "tls": "tls" if p.get("tls") else "",
    }
    sni = _sni(p)
    if sni:
        obj["sni"] = sni
    if _alpn(p):
        obj["alpn"] = ",".join(_alpn(p))
    if p.get("skip-cert-verify"):
        obj["verify_cert"] = False
    return "vmess://" + _b64(json.dumps(obj, ensure_ascii=False, separators=(",", ":")))


def vless(p: dict) -> str:
    host, path = _get_ws(p)
    net = str(p.get("network") or "tcp")
    grpc = (p.get("grpc-opts") or {}).get("grpc-service-name", "")
    reality = p.get("reality-opts") or {}
    q = _query([
        ("encryption", "none"),
        ("security", _tls_mode(p)),
        ("sni", _sni(p)),
        ("fp", p.get("client-fingerprint") or ""),
        ("pbk", reality.get("public-key") or ""),
        ("sid", reality.get("short-id") or ""),
        ("type", net),
        ("host", host),
        ("path", grpc if net == "grpc" else path),
        ("serviceName", grpc if net == "grpc" else ""),
        ("flow", p.get("flow") or ""),
        ("alpn", _alpn(p)),
        ("allowInsecure", "1" if p.get("skip-cert-verify") else ""),
    ])
    return f"vless://{p.get('uuid', '')}@{p['server']}:{p['port']}?{q}#{_q(p['name'])}"


def trojan(p: dict) -> str:
    host, path = _get_ws(p)
    net = str(p.get("network") or "tcp")
    grpc = (p.get("grpc-opts") or {}).get("grpc-service-name", "")
    q = _query([
        ("security", "tls"),
        ("sni", _sni(p)),
        ("type", net),
        ("host", host),
        ("path", grpc if net == "grpc" else path),
        ("serviceName", grpc if net == "grpc" else ""),
        ("alpn", _alpn(p)),
        ("fp", p.get("client-fingerprint") or ""),
        ("allowInsecure", "1" if p.get("skip-cert-verify") else ""),
    ])
    return f"trojan://{urllib.parse.quote(str(p.get('password', '')), safe='')}@{p['server']}:{p['port']}?{q}#{_q(p['name'])}"


def hysteria2(p: dict) -> str:
    q = _query([
        ("sni", _sni(p)),
        ("insecure", "1" if p.get("skip-cert-verify") else ""),
        ("obfs", p.get("obfs") or ""),
        ("obfs-password", p.get("obfs-password") or ""),
        ("alpn", _alpn(p)),
    ])
    url = f"hysteria2://{urllib.parse.quote(str(p.get('password', '')), safe='')}@{p['server']}:{p['port']}"
    return url + (f"?{q}" if q else "") + f"#{_q(p['name'])}"


def tuic(p: dict) -> str:
    q = _query([
        ("sni", _sni(p)),
        ("alpn", _alpn(p)),
        ("congestion_control", p.get("congestion-controller") or ""),
        ("udp_relay_mode", p.get("udp-relay-mode") or ""),
        ("allow_insecure", "1" if p.get("skip-cert-verify") else ""),
    ])
    url = (f"tuic://{urllib.parse.quote(str(p.get('uuid', '')), safe='')}:"
           f"{urllib.parse.quote(str(p.get('password', '')), safe='')}@{p['server']}:{p['port']}")
    return url + (f"?{q}" if q else "") + f"#{_q(p['name'])}"


def anytls(p: dict) -> str:
    q = _query([
        ("sni", _sni(p)),
        ("insecure", "1" if p.get("skip-cert-verify") else ""),
        ("fp", p.get("client-fingerprint") or ""),
        ("alpn", _alpn(p)),
    ])
    url = f"anytls://{urllib.parse.quote(str(p.get('password', '')), safe='')}@{p['server']}:{p['port']}"
    return url + (f"?{q}" if q else "") + f"#{_q(p['name'])}"


def http_like(p: dict) -> str:
    scheme = "https" if p.get("tls") else "http"
    user = str(p.get("username") or "")
    pwd = str(p.get("password") or "")
    auth = ""
    if user and user != "null":
        auth = urllib.parse.quote(user, safe="")
        if pwd and pwd != "null":
            auth += ":" + urllib.parse.quote(pwd, safe="")
        auth += "@"
    return f"{scheme}://{auth}{p['server']}:{p['port']}#{_q(p['name'])}"


def socks5(p: dict) -> str:
    user = str(p.get("username") or "")
    pwd = str(p.get("password") or "")
    auth = ""
    if user:
        auth = urllib.parse.quote(user, safe="") + (":" + urllib.parse.quote(pwd, safe="") if pwd else "") + "@"
    return f"socks5://{auth}{p['server']}:{p['port']}#{_q(p['name'])}"


CONVERTERS = {
    "ss": ss,
    "vmess": vmess,
    "vless": vless,
    "trojan": trojan,
    "hysteria2": hysteria2,
    "tuic": tuic,
    "anytls": anytls,
    "http": http_like,
    "socks5": socks5,
}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("src", help="clash.yaml")
    ap.add_argument("-o", "--output", required=True, help="输出文件（默认 base64 订阅）")
    ap.add_argument("--plain", action="store_true", help="输出明文 URI 列表，不做 base64")
    ap.add_argument("--stats", action="store_true", help="只在 stderr 打印统计")
    ap.add_argument("--min", type=int, default=1,
                    help="少于这么多节点就不写文件（保留上一版），默认 1")
    args = ap.parse_args()

    try:
        import yaml
    except ImportError:
        print("需要 pyyaml: pip install pyyaml", file=sys.stderr)
        return 2

    with open(args.src, encoding="utf-8") as f:
        doc = yload.load(f) or {}
    proxies = doc.get("proxies") or []

    lines, skipped = [], {}
    for p in proxies:
        t = str(p.get("type") or "")
        fn = CONVERTERS.get(t)
        if fn is None:
            skipped[t] = skipped.get(t, 0) + 1
            continue
        if not p.get("server") or not p.get("port"):
            skipped[t + "(缺 server/port)"] = skipped.get(t + "(缺 server/port)", 0) + 1
            continue
        try:
            lines.append(fn(p))
        except Exception as e:  # 单节点失败不影响整体
            key = f"{t}(异常:{type(e).__name__})"
            skipped[key] = skipped.get(key, 0) + 1

    if len(lines) < args.min:
        print(f"[SKIP] 只翻出 {len(lines)} 个节点，少于 --min {args.min}，保留上一版",
              file=sys.stderr)
        return 3

    body = "\n".join(lines) + ("\n" if lines else "")
    if args.plain:
        out = body
    else:
        out = base64.b64encode(body.encode()).decode()

    with open(args.output, "w", encoding="utf-8", newline="\n") as f:
        f.write(out)

    # 记下节点数(结果汇总 / Telegram 通知直接读,不再 base64 解码后数行)
    try:
        import stats as _eta_stats
        _eta_stats.record(args.output, len(lines), kind="sub")
    except Exception:
        pass

    print(f"[OK] 写入 {args.output}: {len(lines)} 个节点"
          + (f", 跳过 {sum(skipped.values())} 个 {skipped}" if skipped else ""),
          file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
