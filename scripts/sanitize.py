#!/usr/bin/env python3
"""清洗 Clash 订阅 YAML,保证输出能被 Clash.Meta (mihomo) 正常加载。

用法:
  python sanitize.py <in.yaml> <out.yaml> --source <来源标识> [--gate --mihomo <内核路径>]

处理内容:
  1. 控制字符:按 go-yaml v3 的码点白名单检查**解码后**的每个字符串值;
  2. 垃圾顶层键:上游错误页残留的标量键(如 "error code: 520")一并剔除;
  3. 名称唯一性:重复节点名/组名、节点名与组名冲突(否则 mihomo 报
     "proxy xxx is the duplicate name",整份配置加载失败);
  4. 悬空引用:丢弃节点/分组后,修复 group->proxy、group->group、rule->目标
     的失效引用(否则 mihomo 报 "proxy group[0]: xxx: 'yyy' not found");
  5. 说明节点:历史版本注入的"说明-"假节点与"说明"分组一律剔除(不再生成);
  6. 输出为可读 UTF-8 YAML(中文 / emoji 原样写入,不再转义成 \\uXXXX);
  7. 写入前二次解析校验 + 可选 mihomo 内核 `-t` 门禁,任一不过即拒绝发布。
  8. 字段类型纠正:http-opts.path、http-opts.headers、h2-opts.host/path、
     ws-opts.path/headers、grpc-opts.grpc-service-name、REALITY short-id、
     vless flow —— 按 mihomo 的强类型结构体改对(一个坏节点就能让整份订阅失败);
  9. 门禁兜底:内核仍报错的那个节点(index 从 "proxy N:" 里取)单独剔除后重测,
     不让单个节点把整份订阅拖死,更不会挤掉上一版已发布文件。

背景:
  go-yaml v3 的读取器只接受白名单码点(U+0009/000A/000D、0x20-0x7E、0x85、
  0xA0-0xD7FF、0xE000-0xFFFD、0x10000-0x10FFFF),遇到真实控制字符
  (C0: 0x00-0x08/0x0B/0x0C/0x0E-0x1F、DEL 0x7F、C1: 0x80-0x84/0x86-0x9F)
  直接报 "yaml: control characters are not allowed"。
  部分订阅源把损坏的 UTF-8 字节写成 "\\x9F" 之类的转义,解析后变成真实控制
  字符 —— 仅靠字节扫描发现不了,必须在解码后的值层面检查。
"""
import argparse
import base64
import os
import re
import shutil
import subprocess
import urllib.parse

import yaml

import yload
from sources import SOURCES

# 这些字段是协议语义,原样保留(解码会改变请求)
# 只有真正参与握手/鉴权的字段保持原样;path 这类展示型协议字段一并解码
_KEEP_RAW_KEYS = {"Host", "serviceName", "server",
                  "password", "uuid", "auth", "psk", "obfs-password", "secret"}

# mihomo 强校验的必填字段:缺一个整份配置就加载失败("proxy N: '' has unset fields:
# cipher, password"),一个坏节点能把 3 万多个节点的 A 直接拖死。这类节点本身也
# 连不上,清洗阶段就丢掉。
REQUIRED_FIELDS = {
    "ss": ("cipher", "password"),
    "ssr": ("cipher", "password", "protocol", "obfs"),
    "vmess": ("uuid",),
    "vless": ("uuid",),
    "trojan": ("password",),
    "tuic": ("uuid", "password"),
    "anytls": ("password",),
    "hysteria": ("up", "down"),
    "hysteria2": ("password",),
    "wireguard": ("private-key", "public-key", "up", "down"),
}


def bad_reality_public_key(proxy):
    """REALITY 的 public-key 必须是 32 字节(base64/base64url),否则内核拒绝整份配置。"""
    reality = proxy.get("reality-opts")
    if not isinstance(reality, dict):
        return ""
    text = str(reality.get("public-key") or "").strip()
    if not text:
        return "缺 public-key"
    pad = "=" * (-len(text) % 4)
    for decoder in (base64.urlsafe_b64decode, base64.b64decode):
        try:
            if len(decoder(text + pad)) == 32:
                return ""
        except Exception:
            continue
    return "public-key 非法"


PORT_MIN, PORT_MAX = 1, 65535


def parse_port(value):
    """端口值 -> int;bool/负数/小数/非数字一律返回 None。"""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value) if value.is_integer() else None
    if isinstance(value, str):
        text = value.strip()
        if text.isdigit():
            return int(text)
    return None


def invalid_port(proxy):
    """端口必须 1..65535:sing-box 的 server_port 是 uint16,越界/字符串都会加载失败。"""
    if not isinstance(proxy, dict):
        return "节点不是映射"
    raw = proxy.get("port")
    if raw is None or str(raw).strip() == "":
        return ""            # 缺 port 交给后续/内核判断
    port = parse_port(raw)
    if port is None:
        return f"port 非数字({raw!r})"
    if not PORT_MIN <= port <= PORT_MAX:
        return f"port 越界({port})"
    return ""


_BAD_PERCENT = re.compile(r"%(?![0-9A-Fa-f]{2})")


def bad_path_escape(proxy):
    """ws/http/h2 的 path 里出现非法百分号转义(%2. 之类)时,sing-box 直接 FATAL:
    create client transport: ws: parse path: invalid URL escape "%2." """
    if not isinstance(proxy, dict):
        return ""
    for key in ("ws-opts", "http-opts", "h2-opts"):
        opts = proxy.get(key)
        if not isinstance(opts, dict):
            continue
        path = opts.get("path")
        if isinstance(path, str) and _BAD_PERCENT.search(path):
            return f"{key}.path 非法百分号转义"
    return ""


def missing_required_fields(proxy):
    """返回节点缺失的必填字段列表(空列表=通过)。"""
    if not isinstance(proxy, dict):
        return ["not-a-mapping"]
    need = REQUIRED_FIELDS.get(str(proxy.get("type", "")).strip().lower())
    if not need:
        return []
    return [k for k in need if not str(proxy.get(k, "") or "").strip()]


# 节点名里不允许出现网址/域名(yoyapai.com、https://xxx 之类)。
# 只认"带点的主机名",所以 IPv4(1.2.3.4)、版本号(v1.19.9)不会被误伤。
_URLISH = re.compile(
    r"(?i)(?:https?://|www[.])[^ \t丨|｜,，、]+"
    r"|(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?[.])+[a-z]{2,24}(?:/[^ \t丨|｜,，、]*)?"
)


def _host_head(host) -> str:
    """取网址的首段(去掉协议、www、端口、路径与后缀):yoyapai.com -> yoyapai。"""
    h = str(host)
    low = h.lower()
    for prefix in ("https://", "http://", "www."):
        if low.startswith(prefix):
            h = h[len(prefix):]
            break
    for sep in ("/", "?", "#"):
        h = h.split(sep)[0]
    h = h.split(":")[0]
    return h.split(".")[0] or ""


_BRACKET_PAIRS = {"[": "]", "(": ")", "（": "）", "【": "】"}


def _strip_unbalanced(s: str) -> str:
    """删掉没有配对的括号(网址被删后常会剩半只括号)。"""
    for op, cl in _BRACKET_PAIRS.items():
        while s.count(op) > s.count(cl):
            i = s.rfind(op)
            s = s[:i] + s[i + 1:]
        while s.count(cl) > s.count(op):
            i = s.rfind(cl)
            s = s[:i] + s[i + 1:]
    return s


# 节点名里不允许出现日期/时间(上游爱写 "2026-10.15更新" 之类)。
# 顺序:先整日期,再紧凑日期,再月-日,再时间,最后一个裸年份。
_DATE_RES = [
    re.compile(r"(?<!\d)(?:19|20)\d{2}\s*[-./年]\s*(?:0?[1-9]|1[0-2])"
               r"(?:\s*[-./月]\s*(?:0?[1-9]|[12]\d|3[01])\s*日?)?(?!\d)"),
    re.compile(r"(?<!\d)(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])(?!\d)"),
    re.compile(r"(?<!\d)(?:0[1-9]|1[0-2])[-./月](?:0?[1-9]|[12]\d|3[01])日?(?!\d)"),
    re.compile(r"(?<!\d)(?:[01]?\d|2[0-3]):[0-5]\d(?::[0-5]\d)?(?!\d)"),
    re.compile(r"(?<!\d)(?:19|20)\d{2}(?!\d)"),
]


def strip_datetime(s: str) -> str:
    """删掉名字里的日期与时间,连带清掉因此剩下的空括号／悬空的"更新"。"""
    for r in _DATE_RES:
        s = r.sub("", s)
    # "KR韩国( 2026-10.15更新)" -> "KR韩国( 更新)" -> "KR韩国"
    s = re.sub(r"[(（【\[]\s*更新(?:时间|日期|于)?\s*[)）】\]]", "", s)
    s = re.sub(r"[\s丨|｜_·,，、-]*更新$", "", s)
    return s


def _tidy_name(s: str) -> str:
    """收尾:折叠多余分隔符、删空括号、去首尾悬空符号。"""
    s = re.sub(r"[ \t]{2,}", " ", s)
    s = re.sub(r"_{2,}", "_", s)
    s = re.sub(r"[丨|｜]{2,}", "丨", s)
    s = re.sub(r"[\[(（【]\s*[\])）】]", "", s)
    s = _strip_unbalanced(s)
    s = re.sub(r"[ \t]{2,}", " ", s)
    return s.strip(_NAME_SEPS + "：:")


# 节点名里有时是 URL 编码(%E9%A6%99%E6%B8%AF),先解码成能看懂的文本
_PCT_RE = re.compile(r"%[0-9A-Fa-f]{2}")


def decode_percent(text) -> str:
    """把 %XX 形式的 URL 编码还原成 UTF-8;解不出来就原样返回。"""
    s = str(text)
    if not _PCT_RE.search(s):
        return s
    try:
        out = urllib.parse.unquote(s, errors="strict")
    except Exception:                       # noqa: BLE001 - 非 UTF-8 编码,保持原样
        return s
    if not out or "\ufffd" in out:
        return s
    return out


_NAME_SEPS = " \t-_·,，、/=|" + chr(92)


# 上游常见的两层脏数据:URL 编码(可能多层) + UTF-8 被当 Latin-1 读过的 mojibake
_MOJIBAKE_HINT = re.compile(r"[ÂÃðÐÑ][\x80-\xbf\u0152-\u2122]?")


def normalize_text(value, rounds=3):
    """把字符串里的 URL 编码层层解开,并尝试修复 mojibake;失败就原样返回。"""
    s = str(value)
    for _ in range(rounds):
        nxt = decode_percent(s)
        if nxt == s:
            break
        s = nxt
    if _MOJIBAKE_HINT.search(s):
        try:
            fixed = s.encode("latin-1").decode("utf-8")
        except (UnicodeEncodeError, UnicodeDecodeError):
            fixed = ""
        if fixed and "\ufffd" not in fixed:
            s = fixed
    return s


def normalize_values(node, key=None):
    """递归把配置里的字符串标准化(协议字段不动:path/Host/serviceName/server)。"""
    if isinstance(node, str):
        return node if key in _KEEP_RAW_KEYS else normalize_text(node)
    if isinstance(node, list):
        return [normalize_values(v, key) for v in node]
    if isinstance(node, dict):
        return {k: normalize_values(v, k) for k, v in node.items()}
    return node


def invalid_sni(value) -> bool:
    """SNI 只能是主机名:带协议头/百分号/空格/非 ASCII/明显垃圾的一律丢掉。"""
    s = str(value or "")
    if not s:
        return False
    if re.search(r"(?i)https?|www\.|%[0-9a-f]{2}", s):
        return True
    if any(ch.isspace() for ch in s):
        return True
    if any(ord(ch) > 126 for ch in s):
        return True
    # 允许正常域名或 IP(有些机场故意用 IP 当 SNI);其余(off/1/空串之类)丢掉
    if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", s):
        return False
    return not re.fullmatch(r"[A-Za-z0-9.-]+\.[A-Za-z]{2,}", s)


def clean_proxy_name(name) -> str:
    """删掉节点名里的网址/域名与日期时间,并清掉因此悬空的分隔符。

    "🇮🇹IT意大利丨yoyapai.com"        -> "🇮🇹IT意大利"
    "KR韩国( 2026-10.15更新)"        -> "KR韩国"
    "🇩🇪DE德国丨yoyapai.com (11)"     -> "🇩🇪DE德国(11)"
    """
    raw = decode_percent(str(name))
    s = strip_datetime(raw)
    if not _URLISH.search(s):
        out = _tidy_name(s)
        return out or "节点"

    kept = []
    for part in re.split(r"[丨|｜]", s):
        t = _URLISH.sub("", part)
        t = re.sub(r"[ \t]{2,}", " ", t).strip(_NAME_SEPS)
        if t:
            kept.append(t)
    out = "丨".join(kept).strip(_NAME_SEPS)
    out = re.sub(r"丨([（(\[])", r"\1", out)   # "…丨(2)" -> "…(2)",不留悬空分隔符
    out = _tidy_name(out)
    if out and re.search(r"[0-9A-Za-z\u4e00-\u9fff]", out):
        return out
    # 名字整个就是网址/只剩符号时,优先用路径末段(如 t.me/wangcai2 -> wangcai2),
    # 其次用主机首段,避免出现 "t" 这种一两个字母的名字
    url = _URLISH.search(s).group(0)
    path = re.split(r"[?#]", url)[-1] if "/" in url else ""
    tail = [seg for seg in path.strip("/").split("/") if seg]
    if tail and re.search(r"[0-9A-Za-z]", tail[-1]):
        return tail[-1]
    return _host_head(url) or "节点"


def clean_label(label) -> str:
    """分组/说明用的名称:删网址,但整段都是网址时保留首段(yoyapai.com -> yoyapai)。"""
    s = decode_percent(label)
    if not _URLISH.search(s):
        return s
    s = _URLISH.sub(lambda m: _host_head(m.group(0)), s)
    s = re.sub(r"[ \t]{2,}", " ", s).strip()
    return s.strip(_NAME_SEPS) or "节点"


# 浏览器指纹取值(mihomo 的 client-fingerprint);带 chrome-120 之类的版本号也算
_BROWSER_FP_RE = re.compile(
    r"(?i)^(chrome|chromium|firefox|safari|edge|360|qq|ios|android|random|randomized)(-\d+)?$"
)
# TLS 证书固定(pinning)的取值:64 位十六进制 / 冒号分隔的十六进制 / base64
_CERT_PIN_RE = re.compile(
    r"^(?:[0-9A-Fa-f]{64}|(?:[0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2}|[A-Za-z0-9+/]{43}=?)$"
)


SS_PLUGIN_ALIASES = {"obfs", "simple-obfs", "obfs-local"}
SS_OBFS_MODES = {"http", "tls"}
SS_V2RAY_MODES = {"websocket", "quic"}


def _normalize_ss_plugin(proxy: dict) -> list:
    """修正 ss 的 plugin / plugin-opts,返回修复说明。

    mihomo 对 ss 插件很挑剔:plugin 只认 obfs、v2ray-plugin,obfs 的 mode 只能是
    http/tls,v2ray-plugin 的 mode 只能是 websocket/quic。上游常见的
    `plugin=obfs;obfs`(没写 "=值")会解析出空 mode,内核报 "obfs mode error: "
    并拒绝加载整份配置。这里按最保守的默认值纠正,认不出的插件直接摘掉。
    """
    fixes = []
    name = str(proxy.get("name", "?"))[:24]
    if str(proxy.get("type", "")).strip().lower() != "ss":
        return fixes
    if proxy.get("plugin") is None:
        return fixes

    kind = str(proxy.get("plugin") or "").strip().lower()
    old = proxy.get("plugin-opts") if isinstance(proxy.get("plugin-opts"), dict) else {}

    if kind in SS_PLUGIN_ALIASES:
        target = "obfs"
    elif kind.startswith("v2ray"):
        target = "v2ray-plugin"
    else:
        del proxy["plugin"]
        proxy.pop("plugin-opts", None)
        fixes.append(f"{name}: 丢弃未知 ss 插件({kind[:16]})")
        return fixes

    if kind != target:
        proxy["plugin"] = target
        fixes.append(f"{name}: plugin->{target}({kind})")

    mode = str(old.get("mode") or "").strip().lower()
    opts = {}
    if target == "obfs":
        if mode not in SS_OBFS_MODES:
            opts["mode"] = "http"
            fixes.append(f"{name}: obfs mode {mode or '空值'}->http")
        else:
            opts["mode"] = mode
        host = old.get("host")
        if isinstance(host, str) and host.strip():
            opts["host"] = host
    else:
        if mode not in SS_V2RAY_MODES:
            opts["mode"] = "websocket"
            fixes.append(f"{name}: v2ray mode {mode or '空值'}->websocket")
        else:
            opts["mode"] = mode
        for key in ("host", "path"):
            v = old.get(key)
            if isinstance(v, str) and v.strip():
                opts[key] = v
        tls = old.get("tls")
        if isinstance(tls, str):
            tls = tls.strip().lower() in ("1", "true", "yes", "on")
            fixes.append(f"{name}: v2ray tls->{tls}")
        if isinstance(tls, bool) or tls is not None:
            opts["tls"] = tls if isinstance(tls, bool) else bool(tls)
    proxy["plugin-opts"] = opts
    return fixes


# REALITY short-id:xray 里是 8 字节以内的十六进制串(偶数位)。上游常见的奇数位、
# 带非十六进制字符、"off" 之类占位值,mihomo 一律报 "invalid REALITY short ID",
# 一个节点就能让整份订阅过不了内核门禁。
_REALITY_SHORT_ID_RE = re.compile(r"^(?:[0-9A-Fa-f]{2}){0,8}$")


def _as_str_list(value):
    """把标量/列表统一成 list[str];实在转不了返回 None。"""
    if isinstance(value, str):
        return [value]
    if isinstance(value, bool):
        return [str(value).lower()]
    if isinstance(value, (int, float)):
        return [str(value)]
    if isinstance(value, list):
        out = []
        for v in value:
            if isinstance(v, str):
                out.append(v)
            elif isinstance(v, (int, float)) and not isinstance(v, bool):
                out.append(str(v))
            else:
                return None
        return out
    return None


def _normalize_transport_opts(proxy: dict) -> list:
    """按 mihomo 的字段类型纠正传输层参数。

    mihomo 用的是强类型结构体,类型不对直接拒绝加载整份配置:
      * http-opts.path 必须是 []string(上游常写单个字符串 "/")
      * http-opts.headers 必须是 map[string][]string
      * h2-opts.path 必须是 string、h2-opts.host 必须是 []string
      * ws-opts.path 必须是 string,headers 必须是 map[string]string
      * grpc-opts.grpc-service-name 必须是 string
    """
    fixes = []
    name = str(proxy.get("name", "?"))[:24]

    http_opts = proxy.get("http-opts")
    if isinstance(http_opts, dict):
        path = http_opts.get("path")
        if path is not None and not isinstance(path, list):
            http_opts["path"] = _as_str_list(path) or ["/"]
            fixes.append(f"{name}: http-opts.path->列表({str(path)[:20]})")
        elif isinstance(path, list):
            kept = [x for x in path if isinstance(x, str)]
            if len(kept) != len(path):
                http_opts["path"] = kept or ["/"]
                fixes.append(f"{name}: http-opts.path 剔除非字符串项")
        headers = http_opts.get("headers")
        if isinstance(headers, dict):
            rebuilt, changed = {}, False
            for k, v in headers.items():
                if isinstance(v, list):
                    vals = [x for x in v if isinstance(x, str)]
                    if len(vals) != len(v):
                        changed = True
                else:
                    vals = _as_str_list(v) or []
                    changed = True
                rebuilt[str(k)] = vals
            if changed:
                http_opts["headers"] = rebuilt
                fixes.append(f"{name}: http-opts.headers 值->列表")

    h2_opts = proxy.get("h2-opts")
    if isinstance(h2_opts, dict):
        path = h2_opts.get("path")
        if isinstance(path, list):
            h2_opts["path"] = path[0] if path and isinstance(path[0], str) else "/"
            fixes.append(f"{name}: h2-opts.path->字符串")
        host = h2_opts.get("host")
        if host is not None and not isinstance(host, list):
            h2_opts["host"] = _as_str_list(host) or []
            fixes.append(f"{name}: h2-opts.host->列表({str(host)[:20]})")

    ws_opts = proxy.get("ws-opts")
    if isinstance(ws_opts, dict):
        path = ws_opts.get("path")
        if isinstance(path, list):
            ws_opts["path"] = path[0] if path and isinstance(path[0], str) else "/"
            fixes.append(f"{name}: ws-opts.path->字符串")
        headers = ws_opts.get("headers")
        if isinstance(headers, dict):
            rebuilt, changed = {}, False
            for k, v in headers.items():
                if isinstance(v, str):
                    rebuilt[str(k)] = v
                else:
                    vals = _as_str_list(v) or [""]
                    rebuilt[str(k)] = vals[0]
                    changed = True
            if changed:
                ws_opts["headers"] = rebuilt
                fixes.append(f"{name}: ws-opts.headers 值->字符串")

    grpc_opts = proxy.get("grpc-opts")
    if isinstance(grpc_opts, dict):
        svc = grpc_opts.get("grpc-service-name")
        if svc is not None and not isinstance(svc, str):
            grpc_opts["grpc-service-name"] = str(svc)
            fixes.append(f"{name}: grpc-service-name->字符串")

    return fixes


def _normalize_vless_flow(proxy: dict) -> list:
    """mihomo 只支持 xtls-rprx-vision;其余(如 xtls-rprx-direct)会让整份配置被拒。"""
    fixes = []
    if str(proxy.get("type", "")).strip().lower() != "vless":
        return fixes
    flow = proxy.get("flow")
    if not isinstance(flow, str):
        return fixes
    text = flow.strip().lower()
    if text in ("", "xtls-rprx-vision"):
        if text != flow:
            proxy["flow"] = text
        return fixes
    del proxy["flow"]
    fixes.append(f"{str(proxy.get('name', '?'))[:24]}: 丢弃不支持的 xtls flow({flow[:20]})")
    return fixes


def _normalize_reality(proxy: dict) -> list:
    """纠正 REALITY 参数:short-id 必须是偶数位十六进制,否则整份配置被内核拒绝。"""
    fixes = []
    name = str(proxy.get("name", "?"))[:24]
    reality = proxy.get("reality-opts")
    if not isinstance(reality, dict):
        return fixes

    sid = reality.get("short-id")
    if sid is not None:
        text = sid.strip() if isinstance(sid, str) else str(sid).strip()
        if not _REALITY_SHORT_ID_RE.match(text):
            del reality["short-id"]
            fixes.append(
                f"{name}: 丢弃非法 REALITY short-id({text[:16] or '空值'},需偶数位十六进制≤16)"
            )
        elif text != sid:
            reality["short-id"] = text

    pk = reality.get("public-key")
    if pk is not None and (not isinstance(pk, str) or not pk.strip()):
        del reality["public-key"]
        fixes.append(f"{name}: 丢弃空 REALITY public-key")
    return fixes


def normalize_proxy_fields(proxy: dict) -> list:
    """把上游常见的老字段/错字段改成 mihomo 认识的写法,返回修复说明。

    `fingerprint` 在 mihomo 里是 TLS 证书固定,浏览器指纹必须写 `client-fingerprint`;
    取值是 chrome/firefox 之类时直接改名,整个订阅才不会因为一个节点被内核拒绝。
    """
    fixes = []
    name = str(proxy.get("name", "?"))[:24]

    # ss 插件参数(mode 空值/非法会直接让内核拒绝整份配置)
    fixes.extend(_normalize_ss_plugin(proxy))

    # 传输层参数类型(http-opts.path / h2-opts.host / ws-opts.path ...)
    fixes.extend(_normalize_transport_opts(proxy))

    # REALITY 参数(short-id 非偶数位十六进制会让整份配置被拒)
    fixes.extend(_normalize_reality(proxy))

    # vless 的 flow 只认 xtls-rprx-vision(其余写法会让整份配置被拒)
    fixes.extend(_normalize_vless_flow(proxy))

    # REALITY 必须开 TLS,否则 mihomo 报 "REALITY requires TLS" 拒绝整份配置
    if proxy.get("reality-opts") and proxy.get("tls") is not True:
        proxy["tls"] = True
        fixes.append(f"{name}: REALITY 补 tls: true")

    # alpn 里有非法码点(上游写坏的 UTF-8):丢掉这个可选字段,别连累整份订阅
    alpn = proxy.get("alpn")
    if isinstance(alpn, list) and any(
        isinstance(x, str) and find_bad_codepoints(x) for x in alpn
    ):
        del proxy["alpn"]
        fixes.append(f"{name}: 丢弃含非法码点的 alpn")

    fp = proxy.get("fingerprint")
    if fp is None:
        return fixes
    value = fp.strip() if isinstance(fp, str) else ""
    if value and _BROWSER_FP_RE.match(value):
        if "client-fingerprint" not in proxy:
            proxy["client-fingerprint"] = value
        del proxy["fingerprint"]
        fixes.append(f"{name}: fingerprint->client-fingerprint({value})")
    elif value and _CERT_PIN_RE.match(value):
        pass                     # 真的是证书固定,原样保留
    else:
        del proxy["fingerprint"]
        fixes.append(f"{name}: 丢弃非法 fingerprint({str(fp)[:16] or '空值'})")
    return fixes


def _rewrite_rule_target(rule: str, rename: dict) -> str:
    """规则出口被改名时同步改写(否则该条规则会变成悬空引用被丢弃)。"""
    target = rule_target(rule)
    if target is None or target not in rename:
        return rule
    parts = split_rule_fields(rule)
    idx = 1 if parts and parts[0].upper() in _NO_PAYLOAD_RULES else 2
    if idx < len(parts):
        parts[idx] = rename[target]
        return ",".join(parts)
    return rule

# go-yaml v3 会把这些字符串解析为非字符串(yaml.v3 resolve.go):
#   显式映射的 bool/null/inf/nan,以及 int/float/timestamp 样式。
_YAML_V3_LITERALS = {
    "true", "True", "TRUE", "false", "False", "FALSE",
    "~", "null", "Null", "NULL",
    ".nan", ".NaN", ".NAN",
    ".inf", ".Inf", ".INF",
    "+.inf", "+.Inf", "+.INF",
    "-.inf", "-.Inf", "-.INF",
    "<<",
}
_YAML_V3_FLOAT = re.compile(r"^[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?$")
_YAML_V3_TIMESTAMP = re.compile(
    r"^[0-9]{4}-[0-9]{1,2}-[0-9]{1,2}([Tt ]+.*)?$"
)

# mihomo/Clash 的合法顶层键。不在表内且值为标量的键视为上游垃圾(错误页残留),
# 直接剔除;不在表内但值是映射/列表的键保留(可能是新版本配置段)。
KNOWN_TOP_LEVEL_KEYS = {
    "port", "socks-port", "mixed-port", "redir-port", "tproxy-port", "routing-mark",
    "allow-lan", "bind-address", "lan-allowed-ips", "lan-disallowed-ips",
    "authentication", "skip-auth-prefixes", "mode", "log-level", "ipv6",
    "external-controller", "external-controller-cors", "external-controller-tls",
    "external-ui", "external-ui-name", "external-ui-url", "secret",
    "interface-name", "dns", "hosts", "proxies", "proxy-groups", "proxy-providers",
    "rules", "rule-providers", "sub-rules", "listeners", "tun", "tuic-server",
    "sniffer", "sniffing", "ntp", "experimental", "profile", "tunnel", "tls",
    "http", "socks", "script", "geodata-mode", "geodata-loader", "geox-url",
    "geo-auto-update", "geo-update-interval", "geosite-matcher",
    "unified-delay", "tcp-concurrent", "find-process-mode",
    "global-ua", "keep-alive-idle", "keep-alive-interval", "disable-keep-alive",
    "cfw-latency-url", "cfw-latency-type", "cfw-latency-timeout",
    "cfw-conn-break-strategy", "clash-for-android", "url-rewrite",
}

# mihomo 内置的固定出口,不算悬空引用。
BUILTIN_TARGETS = {
    "DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE", "GLOBAL", "PROXY",
}

# 规则类型 -> 目标字段下标。无 payload 的规则目标在第 1 段,其余在第 2 段。
_NO_PAYLOAD_RULES = {"MATCH", "FINAL"}


def yaml_v3_needs_quotes(s: str) -> bool:
    """判断字符串在 go-yaml v3 中是否会被解析为数字/布尔/null 等非字符串。"""
    if s in _YAML_V3_LITERALS:
        return True
    if s == "":
        return False  # PyYAML 对空串输出 '' 引号,本身安全
    plain = s.replace("_", "")
    try:
        int(plain, 0)  # 十进制 / 0x / 0o / 0b
        return True
    except ValueError:
        pass
    try:
        int(plain, 16)
        return True
    except ValueError:
        pass
    if _YAML_V3_FLOAT.match(s):
        try:
            float(plain)
            return True
        except ValueError:
            pass
    if _YAML_V3_TIMESTAMP.match(s):
        return True
    return False


class SafeDumper(yaml.SafeDumper):
    pass


def _represent_str(dumper, data):
    if yaml_v3_needs_quotes(data):
        return dumper.represent_scalar("tag:yaml.org,2002:str", data, style='"')
    return yaml.SafeDumper.represent_str(dumper, data)


SafeDumper.add_representer(str, _represent_str)


def count_non_ascii(node):
    """统计结构中所有字符串值的非 ASCII 字符数(仅用于日志展示)。"""
    if isinstance(node, str):
        return sum(1 for c in node if ord(c) > 0x7E)
    if isinstance(node, dict):
        return sum(count_non_ascii(v) for v in node.values())
    if isinstance(node, list):
        return sum(count_non_ascii(v) for v in node)
    return 0


def strip_injected(data):
    """移除历史版本注入的"说明-"假节点与"说明"分组(脚本可重复运行,不生成新节点)。"""
    proxies = data.get("proxies")
    if isinstance(proxies, list):
        data["proxies"] = [
            p for p in proxies
            if not (isinstance(p, dict) and str(p.get("name", "")).startswith("说明-"))
        ]
    groups = data.get("proxy-groups")
    if isinstance(groups, list):
        data["proxy-groups"] = [
            g for g in groups
            if not (isinstance(g, dict) and g.get("name") == "说明")
        ]


def is_allowed(cp: int) -> bool:
    """go-yaml v3 允许的码点白名单(yaml.v3 readerc.go 的检查逻辑)。"""
    return (
        cp in (0x09, 0x0A, 0x0D)
        or 0x20 <= cp <= 0x7E
        or cp == 0x85
        or 0xA0 <= cp <= 0xD7FF
        or 0xE000 <= cp <= 0xFFFD
        or 0x10000 <= cp <= 0x10FFFF
    )


def find_bad_codepoints(text: str):
    """返回文本中所有非法码点(去重)。"""
    return sorted({ord(c) for c in text if not is_allowed(ord(c))})


def check_values(node, path=""):
    """递归检查结构中的所有字符串值,返回违规位置列表 [(path, codepoints)]。"""
    violations = []
    if isinstance(node, dict):
        for k, v in node.items():
            child = f"{path}.{k}" if path else str(k)
            if isinstance(v, str):
                bad = find_bad_codepoints(v)
                if bad:
                    violations.append((child, bad))
            else:
                violations.extend(check_values(v, child))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            child = f"{path}[{i}]"
            if isinstance(v, str):
                bad = find_bad_codepoints(v)
                if bad:
                    violations.append((child, bad))
            else:
                violations.extend(check_values(v, child))
    return violations


def deep_clean(node, removed=None):
    """递归剔除结构中的违规字符串:dict 删键、list 剔除元素,返回清理后的结构。"""
    if removed is None:
        removed = []
    if isinstance(node, dict):
        result = {}
        for k, v in node.items():
            if isinstance(v, str):
                if find_bad_codepoints(v):
                    removed.append(str(k))
                    continue
                result[k] = v
            else:
                result[k] = deep_clean(v, removed)
        return result
    if isinstance(node, list):
        result = []
        for v in node:
            if isinstance(v, str):
                if find_bad_codepoints(v):
                    removed.append(v[:40])
                    continue
                result.append(v)
            else:
                result.append(deep_clean(v, removed))
        return result
    return node


# mihomo 1.19.x 起移除的顶层配置:保留会被内核直接判为错误
REMOVED_TOP_KEYS = {"global-client-fingerprint"}


def drop_junk_keys(data):
    """剔除上游错误页残留的标量顶层键(如 "error code: 520")。"""
    dropped, kept_unknown = [], []
    for k in list(data.keys()):
        if k in REMOVED_TOP_KEYS:
            dropped.append((k, "mihomo 已移除,改在各节点上写 client-fingerprint"))
            del data[k]
            continue
        if k in KNOWN_TOP_LEVEL_KEYS:
            continue
        if isinstance(data[k], (dict, list)):
            kept_unknown.append(k)  # 未知配置段:保留,仅提示
        else:
            dropped.append((k, data[k]))
            del data[k]
    return dropped, kept_unknown


def split_rule_fields(rule: str):
    """按顶层逗号切分规则(括号内的逗号不算)。"""
    parts, buf, depth = [], [], 0
    for ch in rule:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        if ch == "," and depth == 0:
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    parts.append("".join(buf))
    return [p.strip() for p in parts]


def rule_target(rule: str):
    """返回规则的出口目标名;无法判断时返回 None(不做检查)。"""
    if not isinstance(rule, str) or not rule.strip():
        return None
    parts = split_rule_fields(rule)
    if len(parts) < 2:
        return None
    rtype = parts[0].upper()
    if rtype in _NO_PAYLOAD_RULES:
        return parts[1] or None
    if len(parts) >= 3:
        return parts[2] or None
    return None


def unique_names(data):
    """保证节点名/组名全局唯一(mihomo 对重名直接拒绝加载整份配置)。"""
    proxies = data.get("proxies")
    groups = data.get("proxy-groups")
    proxies = proxies if isinstance(proxies, list) else []
    groups = groups if isinstance(groups, list) else []

    group_names = set()
    cleaned_groups = []
    dropped_groups = []
    for g in groups:
        if not isinstance(g, dict):
            continue
        name = str(g.get("name", "") or "")
        if not name or name in group_names:
            dropped_groups.append(name or "<空>")
            continue
        group_names.add(name)
        cleaned_groups.append(g)

    seen = set(group_names)  # 节点名不能与组名相同
    renamed_nodes = []
    dropped_nodes = []
    cleaned_proxies = []
    for p in proxies:
        if not isinstance(p, dict):
            continue
        name = str(p.get("name", "") or "")
        if not name:
            dropped_nodes.append("<空>")
            continue
        if name in seen:
            base, i = name, 2
            while f"{base} #{i}" in seen:
                i += 1
            new_name = f"{base} #{i}"
            p = dict(p, name=new_name)
            renamed_nodes.append((name, new_name))
            name = new_name
        seen.add(name)
        cleaned_proxies.append(p)

    data["proxies"] = cleaned_proxies
    data["proxy-groups"] = cleaned_groups
    return dropped_nodes, dropped_groups, renamed_nodes


def break_group_loops(data):
    """断开 proxy-groups 之间的环(A->B->A 或自引用):mihomo 见到环路直接拒绝整份配置。

    迭代 DFS 找回边,删掉回边指向的那条成员引用(保留其余成员);返回修复说明。
    """
    groups = [g for g in (data.get("proxy-groups") or []) if isinstance(g, dict)]
    by_name = {str(g.get("name", "")): g for g in groups}
    state = {}          # 1=正在栈里 2=已访问完
    dropped = set()     # (from, to) 回边

    for start in by_name:
        if start in state:
            continue
        state[start] = 1
        stack = [(start, 0)]
        while stack:
            name, idx = stack[-1]
            refs = by_name[name].get("proxies")
            refs = refs if isinstance(refs, list) else []
            if idx >= len(refs):
                state[name] = 2
                stack.pop()
                continue
            stack[-1] = (name, idx + 1)
            ref = refs[idx]
            if not (isinstance(ref, str) and ref in by_name):
                continue
            if state.get(ref) == 1:
                dropped.add((name, ref))
            elif ref not in state:
                state[ref] = 1
                stack.append((ref, 0))

    fixes = []
    if dropped:
        for g in groups:
            refs = g.get("proxies")
            if not isinstance(refs, list):
                continue
            name = str(g.get("name", ""))
            kept = []
            for ref in refs:
                if (name, ref) in dropped:
                    fixes.append(f"分组环路: {name}->{ref}")
                else:
                    kept.append(ref)
            g["proxies"] = kept
    return fixes


def repair_references(data):
    """修复丢弃节点/分组后产生的悬空引用(group->*, rule->目标)与分组环路。"""
    proxies = data.get("proxies") or []
    groups = data.get("proxy-groups") or []
    valid = {str(p.get("name")) for p in proxies if isinstance(p, dict)}
    valid |= {str(g.get("name")) for g in groups if isinstance(g, dict)}
    valid |= BUILTIN_TARGETS

    fixes = break_group_loops(data)
    for g in groups:
        refs = g.get("proxies")
        if not isinstance(refs, list):
            continue
        kept = []
        for r in refs:
            if isinstance(r, str) and r in valid:
                kept.append(r)
            else:
                fixes.append(f"{g.get('name')}->{r}")
        if not kept and not g.get("use"):
            kept = ["DIRECT"]
            fixes.append(f"{g.get('name')}->空分组补 DIRECT")
        g["proxies"] = kept

    rules = data.get("rules")
    if isinstance(rules, list):
        kept_rules = []
        for r in rules:
            target = rule_target(r) if isinstance(r, str) else None
            if target is not None and target not in valid:
                fixes.append(f"rule:{target}")
                continue
            kept_rules.append(r)
        data["rules"] = kept_rules
    return fixes


MAX_GATE_PRUNE = 30


def _gate_proxy_index(detail: str):
    """从 mihomo -t 的报错里取出出错的节点下标:proxy 4963: 'http-opts.path' ..."""
    m = re.search(r"proxy (\d+):", detail or "")
    return int(m.group(1)) if m else None


def mihomo_test(config_path, mihomo_bin, workdir, timeout=120):
    """用 mihomo 内核 `-t` 校验配置,返回 (是否通过, 关键输出)。"""
    os.makedirs(workdir, exist_ok=True)
    try:
        proc = subprocess.run(
            [mihomo_bin, "-t", "-d", workdir, "-f", config_path],
            capture_output=True, text=True, timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return False, f"mihomo -t 超时(>{timeout}s)"
    out = (proc.stdout or "") + (proc.stderr or "")
    ok = "test is successful" in out
    lines = [ln for ln in out.splitlines() if "level=error" in ln or "test is" in ln]
    return ok, " | ".join(lines[-2:]) if lines else out.strip()[-200:]


def clean_yaml(src, dst, source, gate=False, mihomo_bin=None, mihomo_dir=None):
    if source not in SOURCES:
        raise SystemExit(f"[FAIL] 未知来源: {source} (可选: {', '.join(SOURCES)})")
    source_label, source_url = SOURCES[source]

    with open(src, "rb") as f:
        raw = f.read()
    try:
        data = yload.loads(raw)
    except Exception as e:
        raise SystemExit(f"[FAIL] {src} YAML 解析失败: {e}") from e
    if data is None:
        raise SystemExit(f"[FAIL] {src} 解析结果为空")
    if not isinstance(data, dict):
        raise SystemExit(f"[FAIL] {src} 顶层不是映射")

    # 0) 移除上一轮注入的说明节点,保证可重复运行
    strip_injected(data)

    dropped_nodes, dropped_groups, renamed_nodes = [], [], []
    dropped_rules = 0
    dropped_other = []

    # 1) 垃圾顶层键(上游错误页残留)
    junk_keys, unknown_keys = drop_junk_keys(data)

    # 1.5) 字符串标准化:URL 编码层层解开 + mojibake 修复
    #      (放在名称清洗之前,解出来的网址才能被后面的规则删掉)
    data = normalize_values(data)

    # 2) 清洗 proxies:任一字段含非法码点则丢弃整个节点
    if isinstance(data.get("proxies"), list):
        cleaned = []
        for p in data["proxies"]:
            if not isinstance(p, dict):
                continue
            # 递归检查:ws-opts.path 这类嵌套字段里的控制字符同样会让 yaml.v3 拒绝
            bad = check_values(p)
            if bad:
                dropped_nodes.append((p.get("name", "?"),
                                      [f"{path}={cps}" for path, cps in bad[:3]]))
                continue
            # 必填字段缺失(ss 少 cipher/password 等):内核拒绝加载整份配置
            missing = missing_required_fields(p)
            if missing:
                dropped_nodes.append((p.get("name", "?"), ["missing " + "/".join(missing)]))
                continue
            # hysteria2 配了 obfs 却没有 obfs-password:mihomo 报 "missing obfs password"
            # 拒绝加载整份配置,而这种节点本身也连不上,直接丢弃
            if str(p.get("type", "")).lower().startswith("hysteria") and p.get("obfs") \
                    and not p.get("obfs-password"):
                dropped_nodes.append((p.get("name", "?"), ["missing obfs password"]))
                continue
            # SNI 只能是主机名:带协议头/空格/emoji 的脏值直接丢掉
            if "sni" in p and invalid_sni(p.get("sni")):
                dropped_other.append((f"sni({p.get('name', '?')})", str(p["sni"])[:40]))
                del p["sni"]
            cleaned.append(p)
        data["proxies"] = cleaned
    else:
        raise SystemExit(f"[FAIL] {src} 缺少 proxies 列表")

    if not data["proxies"]:
        raise SystemExit(f"[FAIL] {src} 清洗后没有任何节点,疑似上游返回错误内容")

    dropped_names = {name for name, _ in dropped_nodes}

    # 2.4) 字段规范化:老字段/错字段改成 mihomo 认识的写法(否则单个节点就能让门禁红)
    field_fixes = []
    for p in data["proxies"]:
        if isinstance(p, dict):
            field_fixes.extend(normalize_proxy_fields(p))

    # 2.45) 字段规范化会把 %81%90 这类值解码成控制字符(go-yaml 直接拒绝),
    #       再递归查一遍;坏节点当场丢掉,不要留到二次校验让整份订阅作废。
    survivors = []
    for p in data["proxies"]:
        viol = check_values(p)
        if viol:
            dropped_nodes.append((p.get("name", "?"),
                                  [f"规范化后非法码点 {viol[0][0]}"]))
            continue
        reality_bad = bad_reality_public_key(p)
        if reality_bad:
            dropped_nodes.append((p.get("name", "?"), [f"REALITY {reality_bad}"]))
            continue
        port_bad = invalid_port(p)
        if port_bad:
            dropped_nodes.append((p.get("name", "?"), [port_bad]))
            continue
        path_bad = bad_path_escape(p)
        if path_bad:
            dropped_nodes.append((p.get("name", "?"), [path_bad]))
            continue
        survivors.append(p)
    data["proxies"] = survivors
    dropped_names = {name for name, _ in dropped_nodes}

    # 2.5) 名称去网址:节点名彻底删掉域名,分组名退化成首段,并同步改写引用。
    #      注意:清掉域名后节点名可能撞上同名分组(如 "🇺🇦 乌克兰 V2CROSS.COM" -> "🇺🇦 乌克兰",
    #      而分组就叫 "🇺🇦 乌克兰")。mihomo 要求节点/分组全局同名唯一,且撞名后分组里原本
    #      指向节点的引用会落到同名分组自己身上形成 ProxyGroup 循环(直接拒绝加载)。
    #      所以这里一次定好最终唯一名字:分组名优先占位,节点重名/撞名就用 " #2/#3" 去重,
    #      并按「旧名 -> 最终名」映射改写分组引用与 rules(旧名唯一,不会把分组引用改错)。
    rename = {}
    proxies = [p for p in data.get("proxies") or [] if isinstance(p, dict)]
    groups = [g for g in data.get("proxy-groups") or [] if isinstance(g, dict)]

    # 分组名先清洗并占位(分组之间的重名稍后由 unique_names 丢弃多余项)
    used = set()
    for g in groups:
        old = str(g.get("name", "") or "")
        if not old:
            continue
        new = clean_label(old) or "分组"
        if new != old:
            rename.setdefault(old, new)
        g["name"] = new
        used.add(new)

    # 节点名清洗后必须唯一,且不能与任何分组同名
    for p in proxies:
        old = str(p.get("name", "") or "")
        base = clean_proxy_name(old) if old else "节点"
        new = base
        if new in used:
            root = re.sub(r"\s+#\d+$", "", base) or base
            i = 2
            while f"{root} #{i}" in used:
                i += 1
            new = f"{root} #{i}"
        used.add(new)
        if old and new != old:
            rename[old] = new
        p["name"] = new

    if rename:
        for g in groups:
            refs = g.get("proxies")
            if isinstance(refs, list):
                g["proxies"] = [rename.get(r, r) if isinstance(r, str) else r for r in refs]
        if isinstance(data.get("rules"), list):
            data["rules"] = [
                _rewrite_rule_target(r, rename) if isinstance(r, str) else r
                for r in data["rules"]
            ]

    # 3) 清洗 proxy-groups:剔除引用已删节点的项;组字段含非法码点则丢组
    if isinstance(data.get("proxy-groups"), list):
        cleaned = []
        for g in data["proxy-groups"]:
            if not isinstance(g, dict):
                continue
            bad = [k for k, v in g.items() if isinstance(v, str) and find_bad_codepoints(v)]
            if bad:
                dropped_groups.append((g.get("name", "?"), bad))
                continue
            refs = g.get("proxies")
            if isinstance(refs, list):
                g["proxies"] = [r for r in refs if r not in dropped_names]
            cleaned.append(g)
        data["proxy-groups"] = cleaned

    # 4) 清洗 rules:剔除含非法码点的行
    if isinstance(data.get("rules"), list):
        cleaned = [r for r in data["rules"] if not (isinstance(r, str) and find_bad_codepoints(r))]
        dropped_rules = len(data["rules"]) - len(cleaned)
        data["rules"] = cleaned

    # 5) 清洗其余顶层字段:嵌套结构中的违规字符串一律剔除
    for k, v in list(data.items()):
        if k in ("proxies", "proxy-groups", "rules"):
            continue
        if isinstance(v, str) and find_bad_codepoints(v):
            dropped_other.append((k, find_bad_codepoints(v)))
            del data[k]
        else:
            removed = []
            data[k] = deep_clean(v, removed)
            if removed:
                dropped_other.append((k, removed[:5]))

    # 6) 名称唯一性 + 悬空引用修复(否则 mihomo 拒绝加载整份配置)
    dup_nodes, dup_groups, renamed_nodes = unique_names(data)
    fixes = repair_references(data)

    # 7) 只统计清洗结果:不再注入"说明-"假节点与"说明"分组(纯净订阅)
    escaped_chars = count_non_ascii(data)

    # 8) 输出为可读 UTF-8 YAML(中文 / emoji 原样保留,不再转义成 \\uXXXX)
    def render():
        return yaml.dump(
            data,
            Dumper=SafeDumper,
            allow_unicode=True,
            default_flow_style=False,
            sort_keys=False,
        ).encode("utf-8")

    out = render()

    # 9) 二次校验:重新解析输出,值层面必须零违规
    violations = check_values(yload.loads(out))
    if violations:
        raise SystemExit(f"[FAIL] {dst} 清洗后仍含非法码点: {violations[:5]}")

    # 10) 先写临时文件,内核门禁通过后再原子替换,保证已发布文件永不倒退。
    #     上游偶尔出现脚本没覆盖到的字段类型错误:此时只丢报错的那个节点并重测,
    #     而不是让整份订阅被一个坏节点拖死(更不会把上一版挤掉)。
    tmp = dst + ".tmp"
    gate_pruned = []
    if gate:
        ok, detail = False, ""
        for _ in range(MAX_GATE_PRUNE + 1):
            with open(tmp, "wb") as f:
                f.write(out)
            ok, detail = mihomo_test(
                tmp, mihomo_bin, mihomo_dir or os.path.dirname(os.path.abspath(tmp))
            )
            if ok:
                break
            idx = _gate_proxy_index(detail)
            proxies = data.get("proxies")
            if idx is None or not isinstance(proxies, list) or not 0 <= idx < len(proxies):
                break
            victim = proxies.pop(idx)
            gate_pruned.append(str(victim.get("name", "?"))[:24])
            repair_references(data)
            out = render()
            violations = check_values(yload.loads(out))
            if violations:
                raise SystemExit(f"[FAIL] {dst} 清洗后仍含非法码点: {violations[:5]}")
        if not ok:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise SystemExit(f"[FAIL] {src} 未通过 mihomo 内核校验,拒绝发布: {detail}")
    else:
        with open(tmp, "wb") as f:
            f.write(out)
    os.replace(tmp, dst)

    total = len(dropped_nodes) + len(dup_nodes) + len(dropped_groups) + len(dup_groups) \
        + dropped_rules + len(dropped_other) + len(junk_keys) + len(fixes) + len(rename) \
        + len(field_fixes) + len(gate_pruned)
    print(f"[OK] {src} -> {dst} (来源: {source_label})")
    print(f"     非 ASCII 字符 {escaped_chars} 个(仅统计,不再写进节点名)")
    print(f"     节点: 丢弃 {len(dropped_nodes)} 个(控制字符)、{len(dup_nodes)} 个(无名/重复)")
    if dropped_names:
        print(f"     被丢弃节点示例: {[n for n, _ in dropped_nodes][:5]}")
    if renamed_nodes:
        print(f"     重命名冲突节点 {len(renamed_nodes)} 个: {renamed_nodes[:3]}")
    if rename:
        print(f"     名称去网址 {len(rename)} 个: {list(rename.items())[:3]}")
    if field_fixes:
        print(f"     字段规范化 {len(field_fixes)} 处: {field_fixes[:3]}")
    if dropped_groups:
        print(f"     分组: 丢弃 {len(dropped_groups)} 个(控制字符)")
    if dup_groups:
        print(f"     分组: 丢弃 {len(dup_groups)} 个(重复/无名)")
    if dropped_rules:
        print(f"     rules: 剔除 {dropped_rules} 条(控制字符)")
    if fixes:
        print(f"     引用修复 {len(fixes)} 处: {fixes[:5]}")
    if junk_keys:
        print(f"     垃圾顶层键: 剔除 {junk_keys}")
    if unknown_keys:
        print(f"     未知配置段(保留): {unknown_keys}")
    if dropped_other:
        print(f"     其他: 剔除 {len(dropped_other)} 项: {dropped_other[:5]}")
    if gate_pruned:
        print(f"     门禁兜底: 内核仍报错的 {len(gate_pruned)} 个节点已剔除: {gate_pruned[:5]}")
    print(f"     非 ASCII 字符: {escaped_chars} 个")
    if gate:
        print("     内核门禁: mihomo -t 通过")
    if total == 0:
        print("     无需清洗,已原样重编码")

    # 顺手记下节点数:后面的「结果汇总」「Telegram 通知」直接读,不再各解析一遍
    # (T/clash.yaml 7.8 万节点 19MB,全量解析一次要 40 秒上下)。
    try:
        import stats as _eta_stats
        _eta_stats.record(dst, len(data.get("proxies") or []), kind="clash")
    except Exception:
        pass


def main():
    ap = argparse.ArgumentParser(description="清洗 Clash 订阅 YAML(控制字符/重名/悬空引用)并剔除说明节点")
    ap.add_argument("src")
    ap.add_argument("dst")
    ap.add_argument("--source", required=True, choices=list(SOURCES), help="订阅来源标识")
    ap.add_argument("--gate", action="store_true", help="发布前用 mihomo -t 校验")
    ap.add_argument("--mihomo", default=os.environ.get("MIHOMO_BIN", "mihomo"), help="mihomo 内核路径")
    ap.add_argument("--mihomo-dir", default=os.environ.get("MIHOMO_DIR", ""), help="mihomo 工作目录(复用地理库缓存)")
    args = ap.parse_args()

    if args.gate and not (os.path.isfile(args.mihomo) or shutil.which(args.mihomo)):
        raise SystemExit(f"[FAIL] 找不到 mihomo 内核: {args.mihomo}(可用 --mihomo 指定)")
    clean_yaml(args.src, args.dst, args.source,
               gate=args.gate, mihomo_bin=args.mihomo, mihomo_dir=args.mihomo_dir or None)


if __name__ == "__main__":
    main()
