#!/usr/bin/env python3
"""抓取：爬虫（TG 频道 + 网页模糊 + 直连订阅，移植自 hkjych/Y）→ output/T/clash.yaml，
另外保留原有的 yoyapai.com 每日文章抓取。

爬虫流程（移植自 hkjych/Y 的 SubscriptionCollector）：
  1. 种子来源（scripts/t_sources.yaml）：
       tgchannel  Telegram 频道，自动转成 https://t.me/s/<频道> 抓
       web_pages  网页模糊抓取，从 HTML 里找订阅链接与节点分享链接
       subscribe  直连订阅，固定地址直接下载
  2. 页面里抓出所有 http(s) 链接，过滤静态资源/噪声域名，GitHub blob 链接自动转
     raw.githubusercontent.com（否则拉回来是网页）；
  3. 逐个下载候选订阅，识别三种形态：Clash 配置（proxies:）/ Base64 编码的 URI
     列表 / 明文分享链接；少于 min_nodes 个节点、含「已过期/请购买」之类垃圾文案的
     订阅一律丢弃；
  4. 节点按 type/server/port/uuid 等关键字段去重（与 scripts/uri_to_clash.py 同一
     套规则），写 output/T/clash.raw.yaml，再调 scripts/sanitize.py 清洗并发布
     output/T/clash.yaml：清洗/门禁不通过就保留上一版，绝不发布半成品。

产物：
  output/T/clash.yaml           清洗后的爬虫节点（发布成功的才是这份）
  output/T/clash.raw.yaml       本轮原始结果（不入库，发布成功后删除）
  output/T/collected_nodes.txt  历史累计节点池（不入库，Y 的 collected_nodes.txt）
  output/T/sources.json         本轮统计（不入库）
  output/T/failed.log           失败/低质量链接明细（不入库）

用法：
  python scripts/scraper.py                   # 爬虫 + yoyapai（默认，Actions 走这条）
  python scripts/scraper.py --only subscribe  # 只跑直连订阅（tg,web,subscribe）
  python scripts/scraper.py --skip-crawl      # 只跑 yoyapai
  python scripts/scraper.py --skip-yoyapai    # 只跑爬虫
  python scripts/scraper.py --seed-limit 5 -v # 每类只取 5 个种子（调试）
  python scripts/scraper.py --dry-run         # 只扫页面统计候选，不下载订阅
"""
import argparse
import base64
import concurrent.futures as futures
import html
import ipaddress
import json
import os
import random
import re
import time
from urllib.parse import urlparse

import requests
import yaml
from bs4 import BeautifulSoup

import sanitize
import uri_to_clash
from sources import SOURCES

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# ---- 爬虫来源 T 的产物路径（对应 sources.py 里的 "T"）----
SRC = "T"
OUT_DIR = os.path.join(ROOT, "output", SRC)
RAW_YAML = os.path.join(OUT_DIR, "clash.raw.yaml")
POOL_TXT = os.path.join(OUT_DIR, "collected_nodes.txt")
STATS_JSON = os.path.join(OUT_DIR, "sources.json")
FAILED_LOG = os.path.join(OUT_DIR, "failed.log")
DEFAULT_SEEDS = os.path.join(ROOT, "scripts", "t_sources.yaml")

# Y 里的链接/节点正则（补上 hy2、hysteria、tuic，去掉 uri_to_clash 不认的 ssr）
URL_RE = re.compile(r"https?://[-A-Za-z0-9+&@#/%?=~_|!:,.;]+[-A-Za-z0-9+&@#/%=~_|]")
NODE_RE = re.compile(
    r"(?:ss|vmess|vless|trojan|hysteria2|hysteria|hy2|tuic)://[^\s\"'<>`\\]+", re.I)

UA_POOL = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/138.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/138.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/138.0.0.0 Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) "
    "Version/17.4 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 14; SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/138.0.0.0 Mobile Safari/537.36",
]

STATIC_EXT = (
    ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".ico", ".svg",
    ".css", ".js", ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".mp3", ".mp4", ".avi", ".mov", ".wmv", ".flv", ".mkv", ".webm",
    ".zip", ".rar", ".7z", ".tar", ".gz", ".xz", ".iso", ".dmg", ".exe",
    ".apk", ".deb", ".rpm", ".msi", ".pdf", ".doc", ".docx", ".xls", ".xlsx",
)

# Y 的噪声域名表（Telegram 自身的链接、静态 CDN、GitHub 页脚等）
NOISE_SUBSTR = (
    "//t.me/", "telegram.org", "telesco.pe", "cdn-telegram.org",
    "w3.org", "schema.org", "google.com", "gstatic.com", "googleapis.com",
    "github.com/site", "github.com/features", "github.com/pricing",
    "github.com/login", "github.com/join", "github.com/about",
)

SPAM_KEYWORDS = ("已过期", "请购买", "试用结束", "联系客服", "已到期")

VERBOSE = False


def info(msg):
    print(msg, flush=True)


def debug(msg):
    if VERBOSE:
        print(f"      {msg}", flush=True)


# --------------------------------------------------------------------------
# 基础工具
# --------------------------------------------------------------------------
class FetchError(RuntimeError):
    """请求失败（状态码 >= 400 / 超时 / 内容读不出来）。"""


def fetch_bytes(url, timeout=8, limit=3 * 1024 * 1024, retries=1):
    """带一次重试的 GET，读到 limit 字节就停（防止大文件把内存吃满）。"""
    last = None
    for attempt in range(retries + 1):
        try:
            resp = requests.get(
                url,
                headers={"User-Agent": random.choice(UA_POOL), "Accept": "*/*"},
                timeout=timeout, stream=True, allow_redirects=True,
            )
            try:
                if resp.status_code >= 400:
                    raise FetchError(f"http_{resp.status_code}")
                buf = bytearray()
                for chunk in resp.iter_content(8192):
                    buf += chunk
                    if len(buf) >= limit:
                        break
                return bytes(buf)
            finally:
                resp.close()
        except Exception as e:  # noqa: BLE001 - 统一换成 FetchError
            last = e
            if attempt < retries:
                time.sleep(1)
    raise FetchError(str(last))


def is_safe_url(url):
    """SSRF 兜底：只允许 http/https 公网地址（Y 的 utils.is_safe_url 简化版）。"""
    try:
        p = urlparse(url)
    except Exception:
        return False
    if p.scheme not in ("http", "https") or not p.hostname:
        return False
    host = p.hostname.strip("[]").lower()
    if host in ("localhost", "0.0.0.0", "::1", "metadata.google.internal"):
        return False
    if host.endswith(".local") or host.endswith(".internal") or host.endswith(".localhost"):
        return False
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            return False
    except ValueError:
        pass
    return True


def safe_server(server):
    """节点 server 字段同样不允许内网/本机地址（这类节点在本机永远连不上）。"""
    host = str(server or "").strip().strip("[]").lower()
    if not host:
        return False
    try:
        ip = ipaddress.ip_address(host)
        return not (ip.is_private or ip.is_loopback or ip.is_link_local
                    or ip.is_reserved or ip.is_multicast or ip.is_unspecified)
    except ValueError:
        return True


def normalize_tg(url):
    """t.me/xxx、t.me/s/xxx、@xxx、纯频道名 -> https://t.me/s/xxx。"""
    url = str(url or "").strip()
    if not url:
        return ""
    if url.startswith("@"):
        return f"https://t.me/s/{url[1:]}"
    m = re.search(r"(?:t\.me|telegram\.me)/(?:s/)?([A-Za-z0-9_]+)", url, re.I)
    if m and m.group(1).lower() not in ("s", "share", "joinchat", "addstickers", "iv"):
        return f"https://t.me/s/{m.group(1)}"
    if "/" not in url and " " not in url:
        return f"https://t.me/s/{url}"
    return ""


def to_raw_github(url):
    """github.com/u/r/blob/<branch>/<path> -> raw.githubusercontent.com/u/r/<branch>/<path>。"""
    m = re.match(r"https?://github\.com/([^/]+)/([^/]+)/(?:blob|raw)/(.+)$", url, re.I)
    if m:
        user, repo, rest = m.groups()
        return f"https://raw.githubusercontent.com/{user}/{repo}/{rest}"
    return url


def github_owner(url):
    low = url.lower()
    for marker in ("raw.githubusercontent.com/", "gist.githubusercontent.com/", "github.com/"):
        if marker in low:
            tail = low.split(marker, 1)[1]
            user = tail.split("/", 1)[0]
            return user or None
    return None


def clean_nodes(items):
    """去掉尾部标点、过短、重复的分享链接。"""
    out, seen = [], set()
    for raw in items:
        node = str(raw).strip().rstrip("),.;。，、）】>\"'")
        if "://" not in node or len(node) < 16:
            continue
        if node in seen:
            continue
        seen.add(node)
        out.append(node)
    return out


def extract_links(text, base=""):
    """页面 -> 候选订阅链接（含 GitHub blob 转 raw）。"""
    decoded = html.unescape(text)
    out, seen = [], set()
    for raw in URL_RE.findall(decoded):
        url = raw.rstrip(".,;:!?)]}\"'")
        url = to_raw_github(url)
        if not url or url == base or len(url) > 2048:
            continue
        low = url.lower()
        if any(s in low for s in NOISE_SUBSTR):
            continue
        if low.endswith(STATIC_EXT):
            continue
        if not is_safe_url(url):
            continue
        key = url.split("#", 1)[0]
        if key in seen:
            continue
        seen.add(key)
        out.append(url)
    return out


def dedupe_candidates(urls, per_owner=4):
    """同一 GitHub 用户只留前几条，避免一个仓库刷满候选池（Y 的 _dedupe_github_users）。"""
    seen, owners, out = set(), {}, []
    for url in urls:
        key = url.split("#", 1)[0]
        if key in seen:
            continue
        owner = github_owner(url)
        if owner:
            if owners.get(owner, 0) >= per_owner:
                continue
            owners[owner] = owners.get(owner, 0) + 1
        seen.add(key)
        out.append(url)
    return out


# --------------------------------------------------------------------------
# 抓页面 / 解订阅
# --------------------------------------------------------------------------
def scan_seed(url, timeout, limit):
    """抓一个种子页面，返回 {"links": [...], "nodes": [...], "error": str|None}。"""
    result = {"url": url, "links": [], "nodes": [], "error": None}
    try:
        raw = fetch_bytes(url, timeout=timeout, limit=limit)
    except FetchError as e:
        result["error"] = str(e)
        return result
    text = raw.decode("utf-8", "ignore")
    result["links"] = extract_links(text, base=url)
    result["nodes"] = clean_nodes(NODE_RE.findall(html.unescape(text)))
    if not result["links"] and not result["nodes"]:
        result["error"] = "empty_page"
    return result


def harvest(text):
    """从一份订阅内容里取节点：Clash proxies / 明文 URI / Base64。"""
    decoded = html.unescape(text)
    nodes = clean_nodes(NODE_RE.findall(decoded))
    proxies = []
    if "proxies:" in decoded:
        try:
            data = yaml.safe_load(decoded)
        except Exception:
            data = None
        if isinstance(data, dict) and isinstance(data.get("proxies"), list):
            proxies = [
                p for p in data["proxies"]
                if isinstance(p, dict) and p.get("type") and p.get("server") and p.get("port")
            ]
    if not nodes and not proxies:
        compact = "".join(decoded.split())
        if len(compact) >= 64 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", compact):
            try:
                raw = base64.b64decode(compact + "=" * (-len(compact) % 4))
                nodes = clean_nodes(NODE_RE.findall(raw.decode("utf-8", "ignore")))
            except Exception:
                nodes = []
    return nodes, proxies


def check_candidate(url, timeout, limit, min_nodes, quality):
    """下载一个候选订阅，返回结果字典（ok/count/kind/nodes/proxies/reason）。"""
    res = {"url": url, "ok": False, "reason": "", "kind": "", "count": 0,
           "nodes": [], "proxies": []}
    try:
        raw = fetch_bytes(url, timeout=timeout, limit=limit)
    except FetchError as e:
        res["reason"] = str(e)
        return res
    text = raw.decode("utf-8", "ignore")
    nodes, proxies = harvest(text)
    count = len(nodes) + len(proxies)
    res["kind"] = "clash" if proxies else ("uri" if nodes else "")
    res["count"] = count
    if count == 0:
        res["reason"] = "no_nodes"
        return res
    if quality and count < min_nodes:
        res["reason"] = f"low_nodes({count}<{min_nodes})"
        return res
    low = text.lower()
    if any(k in low for k in SPAM_KEYWORDS):
        res["reason"] = "spam_content"
        return res
    res.update(ok=True, nodes=nodes, proxies=proxies)
    return res


# --------------------------------------------------------------------------
# 写盘
# --------------------------------------------------------------------------
def read_pool():
    if not os.path.isfile(POOL_TXT):
        return set()
    try:
        with open(POOL_TXT, encoding="utf-8") as f:
            return {line.strip() for line in f if "://" in line}
    except Exception as e:  # noqa: BLE001
        info(f"  [WARN] 读取历史节点池失败（当作空池）: {e}")
        return set()


def write_pool(nodes, limit):
    nodes = {n for n in nodes if "://" in n and len(n) > 15}
    if limit and len(nodes) > limit:
        info(f"  [INFO] 节点池 {len(nodes)} 超过上限 {limit}，随机采样保留")
        nodes = set(random.sample(sorted(nodes), limit))
    os.makedirs(OUT_DIR, exist_ok=True)
    tmp = POOL_TXT + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write("\n".join(sorted(nodes)))
    os.replace(tmp, POOL_TXT)
    return len(nodes)


def merge_proxies(clash_proxies, uri_proxies, max_nodes):
    """按节点关键字段去重（与 uri_to_clash 一致），顺便丢掉内网 server。"""
    merged, seen = [], set()
    for proxy in list(clash_proxies) + list(uri_proxies):
        if not safe_server(proxy.get("server")):
            continue
        key = uri_to_clash._node_key(proxy)  # noqa: SLF001 - 与清洗脚本共用一套判重规则
        if key in seen:
            continue
        seen.add(key)
        merged.append(proxy)
    if max_nodes and len(merged) > max_nodes:
        merged = merged[:max_nodes]
    for i, proxy in enumerate(merged):
        if not proxy.get("name"):
            proxy["name"] = f"t-{i + 1}"
    return merged


def write_raw_yaml(proxies):
    os.makedirs(OUT_DIR, exist_ok=True)
    tmp = RAW_YAML + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        yaml.safe_dump({"proxies": proxies}, f, allow_unicode=True, sort_keys=False,
                       width=4096)
    os.replace(tmp, RAW_YAML)


def write_failed_log(rows, limit):
    os.makedirs(OUT_DIR, exist_ok=True)
    lines = [f"{reason}\t{url}" for url, reason in rows[:limit]]
    tmp = FAILED_LOG + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    os.replace(tmp, FAILED_LOG)


def write_stats(stats):
    os.makedirs(OUT_DIR, exist_ok=True)
    tmp = STATS_JSON + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(stats, f, ensure_ascii=False, indent=2)
    os.replace(tmp, STATS_JSON)


def load_config(path):
    with open(path, encoding="utf-8-sig") as f:
        data = yaml.safe_load(f) or {}
    if not isinstance(data, dict):
        raise RuntimeError(f"配置文件格式不对: {path}")
    return data


def parse_only(value):
    if not value:
        return {"tg", "web", "subscribe"}
    names = {x.strip() for x in value.split(",") if x.strip()}
    unknown = names - {"tg", "web", "subscribe"}
    if unknown:
        raise RuntimeError(f"--only 只支持 tg,web,subscribe，收到: {sorted(unknown)}")
    return names


# --------------------------------------------------------------------------
# 发布：清洗（sanitize.py）+ 可选 mihomo 内核门禁
# --------------------------------------------------------------------------
def gate_settings():
    """Actions 里 MIHOMO_GATE=1 才跑内核门禁；本地没内核时自动跳过。"""
    if os.environ.get("MIHOMO_GATE") != "1":
        return False, None, None
    bin_path = os.environ.get("MIHOMO_BIN") or ""
    if not bin_path or not os.path.isfile(bin_path):
        return False, None, None
    return True, bin_path, os.environ.get("MIHOMO_DIR") or OUT_DIR


def publish_clash():
    """output/T/clash.raw.yaml -> 清洗 -> output/T/clash.yaml（成功后删掉 raw）。"""
    if not os.path.isfile(RAW_YAML):
        return False
    if SRC not in SOURCES:
        raise RuntimeError(f"sources.py 里没有登记来源 {SRC}")
    gate, bin_path, mihomo_dir = gate_settings()
    dst = os.path.join(OUT_DIR, "clash.yaml")
    sanitize.clean_yaml(RAW_YAML, dst, SRC, gate=gate, mihomo_bin=bin_path,
                        mihomo_dir=mihomo_dir)
    os.unlink(RAW_YAML)
    return True


# --------------------------------------------------------------------------
# 爬虫主流程
# --------------------------------------------------------------------------
def crawl(seeds_path, only="", limit=0, max_nodes=0, dry_run=False):
    """跑一轮爬虫：种子 -> 候选订阅 -> 节点 -> output/T/clash.raw.yaml。"""
    cfg = load_config(seeds_path)
    perf = cfg.get("performance") or {}
    qc = cfg.get("quality_control") or {}
    limits = cfg.get("limits") or {}

    workers = int(perf.get("max_workers", 32))
    page_workers = int(perf.get("page_workers", 12))
    limit_mb = int(perf.get("content_limit_mb", 3))
    timeout = int(perf.get("request_timeout", 8))
    limit_bytes = max(1, limit_mb) * 1024 * 1024
    min_nodes = int(qc.get("min_nodes", 3))
    quality = bool(qc.get("enable_quality_check", True))
    max_candidates = int(limits.get("max_candidates", 0))  # 0 = 不限
    max_output = max_nodes or int(limits.get("max_output_nodes", 0))  # 0 = 不限
    max_pool = int(limits.get("max_pool_nodes", 10000))
    max_fail_log = int(limits.get("max_failures_logged", 2000))

    only_set = parse_only(only)
    tg_seeds = [u for u in (normalize_tg(x) for x in (cfg.get("tgchannel") or [])) if u]
    web_seeds = [str(x).strip() for x in (cfg.get("web_pages") or []) if str(x).strip()]
    subscribe = [str(x).strip() for x in (cfg.get("subscribe") or []) if str(x).strip()]

    def take(seq):
        seq = list(dict.fromkeys(seq))
        return seq[:limit] if limit else seq

    tg_seeds, web_seeds, subscribe = take(tg_seeds), take(web_seeds), take(subscribe)

    t0 = time.time()
    print("=" * 64)
    print(f"爬虫抓取: TG 频道 {len(tg_seeds) if 'tg' in only_set else 0} 个, "
          f"网页 {len(web_seeds) if 'web' in only_set else 0} 个, "
          f"直连订阅 {len(subscribe) if 'subscribe' in only_set else 0} 个")

    # 每轮先清掉上一轮的 raw，抓不到东西时已发布的 clash.yaml 保持原样
    os.makedirs(OUT_DIR, exist_ok=True)
    for path in (RAW_YAML, RAW_YAML + ".tmp"):
        if os.path.exists(path):
            os.unlink(path)

    page_nodes = set()
    candidates = []
    page_ok = page_fail = 0
    page_failures = []

    tasks = []
    if "tg" in only_set:
        tasks += [("tg", u) for u in tg_seeds]
    if "web" in only_set:
        tasks += [("web", u) for u in web_seeds]

    if tasks:
        print(f"[1/3] 抓取种子页面（并发 {page_workers}）")
        with futures.ThreadPoolExecutor(max_workers=max(1, page_workers)) as ex:
            futs = {ex.submit(scan_seed, url, timeout, limit_bytes): (kind, url)
                    for kind, url in tasks}
            for fut in futures.as_completed(futs):
                kind, url = futs[fut]
                try:
                    res = fut.result()
                except Exception as e:  # noqa: BLE001 - 单个种子失败不影响整体
                    res = {"url": url, "links": [], "nodes": [], "error": str(e)}
                if res["error"]:
                    page_fail += 1
                    page_failures.append((url, res["error"]))
                    debug(f"[{kind}] {url} 失败: {res['error']}")
                    continue
                page_ok += 1
                page_nodes.update(res["nodes"])
                candidates.extend(res["links"])
                debug(f"[{kind}] {url} 链接 {len(res['links'])} 节点 {len(res['nodes'])}")
        print(f"      页面成功 {page_ok}, 失败 {page_fail}, "
              f"发现链接 {len(candidates)}, 页面内直出节点 {len(page_nodes)}")

    if "subscribe" in only_set:
        candidates.extend(subscribe)

    candidates = dedupe_candidates(candidates)
    if max_candidates and len(candidates) > max_candidates:
        print(f"      候选 {len(candidates)} 超过上限 {max_candidates}，截断")
        candidates = candidates[:max_candidates]
    print(f"[2/3] 候选订阅 {len(candidates)} 个")

    if dry_run:
        print(f"[dry-run] 结束，耗时 {time.time() - t0:.0f}s")
        return {"dry_run": True, "candidates": len(candidates),
                "nodes": {"output": 0}}

    results = []
    if candidates:
        with futures.ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
            futs = {ex.submit(check_candidate, url, timeout, limit_bytes, min_nodes,
                              quality): url for url in candidates}
            for i, fut in enumerate(futures.as_completed(futs), 1):
                try:
                    res = fut.result()
                except Exception as e:  # noqa: BLE001
                    res = {"url": futs[fut], "ok": False, "reason": str(e),
                           "kind": "", "count": 0, "nodes": [], "proxies": []}
                results.append(res)
                if res["ok"]:
                    debug(f"[{i}/{len(candidates)}] OK {res['kind']} "
                          f"{res['count']} {res['url']}")
                else:
                    debug(f"[{i}/{len(candidates)}] -- {res['reason']} {res['url']}")

    valid = [r for r in results if r["ok"]]
    low = [r for r in results if not r["ok"] and r["reason"].startswith("low_nodes")]
    failed = [r for r in results if not r["ok"]
              and not r["reason"].startswith("low_nodes")]
    uri_nodes = set(page_nodes)
    clash_proxies, uri_count = [], 0
    for r in valid:
        uri_nodes.update(r["nodes"])
        clash_proxies.extend(r["proxies"])
        uri_count += len(r["nodes"])
    print(f"      有效订阅 {len(valid)}（Clash "
          f"{sum(1 for r in valid if r['kind'] == 'clash')}, URI "
          f"{sum(1 for r in valid if r['kind'] == 'uri')}）, "
          f"低质量 {len(low)}, 失败 {len(failed)}")

    print("[3/3] 换算节点并写盘")
    uri_proxies, stat = uri_to_clash.convert("\n".join(sorted(uri_nodes)), max_nodes=0)
    print(f"      URI 解析: 扫描 {stat['lines']} 行, 成功 {stat['ok']}, "
          f"去重 {stat['dup']}, 跳过 {stat['skip']}")
    proxies = merge_proxies(clash_proxies, uri_proxies, max_output)

    stats = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "duration_sec": round(time.time() - t0, 1),
        "seeds": {"tg": len(tg_seeds) if "tg" in only_set else 0,
                  "web": len(web_seeds) if "web" in only_set else 0,
                  "subscribe": len(subscribe) if "subscribe" in only_set else 0},
        "pages": {"ok": page_ok, "failed": page_fail,
                  "failures": page_failures[:50]},
        "candidates": len(candidates),
        "subscriptions": {"valid": len(valid),
                          "clash": sum(1 for r in valid if r["kind"] == "clash"),
                          "uri": sum(1 for r in valid if r["kind"] == "uri"),
                          "low_quality": len(low), "failed": len(failed)},
        "nodes": {"uri": uri_count, "clash": len(clash_proxies),
                  "output": len(proxies), "pool": 0},
        "failed": [[r["url"], r["reason"]] for r in (failed + low)[:200]],
    }

    if not proxies:
        write_stats(stats)
        print("  [WARN] 本轮没有解析出任何节点，不写 clash.raw.yaml（保留上一版 output/T）")
        return stats

    write_raw_yaml(proxies)
    pool = read_pool() | set(uri_nodes)
    stats["nodes"]["pool"] = write_pool(pool, max_pool)
    write_failed_log([(r["url"], r["reason"]) for r in failed + low], max_fail_log)
    write_stats(stats)
    print(f"      [OK] {len(proxies)} 个节点 -> {os.path.relpath(RAW_YAML, ROOT)}")
    print(f"      节点池 {len(pool)} 条 -> {os.path.relpath(POOL_TXT, ROOT)}")
    print(f"      统计 -> {os.path.relpath(STATS_JSON, ROOT)}")
    return stats


# --------------------------------------------------------------------------
# yoyapai.com 免费节点文章（原有功能）
# --------------------------------------------------------------------------
BASE_URL = "https://yoyapai.com"
CATEGORY_URL = SOURCES["yoyapai"][1]
RAW_PATH = os.path.join(ROOT, "output", "yoyapai", "clash.raw.yaml")
LATEST_JSON = os.path.join(ROOT, "latest_urls.json")
WORKERS = 4
RETRIES = 2

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                  "(KHTML, like Gecko) Chrome/138.0.0.0 Safari/537.36",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
}

# 节点订阅链接(freenode.yoyapai.com)
NODE_LINK_PATTERN = re.compile(
    r'https?://freenode\.yoyapai\.com/\d{4}/\d{2}/[^"\'<>\s]+?\.(?:yaml|txt)',
    re.IGNORECASE,
)


def fetch(url, timeout=20):
    """带重试的 GET,返回 text。"""
    last = None
    for i in range(RETRIES + 1):
        try:
            resp = requests.get(url, headers=HEADERS, timeout=timeout)
            resp.raise_for_status()
            resp.encoding = "utf-8"
            return resp.text
        except Exception as e:  # noqa: BLE001
            last = e
            if i < RETRIES:
                time.sleep(1 + i)
    raise last


def parse_article_list(page_html):
    """解析分类页,返回 [{title, link, excerpt}]。"""
    soup = BeautifulSoup(page_html, "html.parser")
    articles = []
    for li in soup.select("ul.wp-block-post-template > li.wp-block-post"):
        title_tag = li.select_one("h2.wp-block-post-title a")
        if not title_tag:
            continue
        excerpt_tag = li.select_one(".wp-block-post-excerpt__excerpt")
        articles.append({
            "title": title_tag.get_text(strip=True),
            "link": title_tag.get("href", ""),
            "excerpt": excerpt_tag.get_text(strip=True) if excerpt_tag else "",
        })
    return articles


def extract_node_links(article_html):
    """从文章页提取 freenode.yoyapai.com 订阅链接(按出现顺序去重)。"""
    decoded = html.unescape(article_html)
    seen, unique = set(), []
    for link in NODE_LINK_PATTERN.findall(decoded):
        if link not in seen:
            seen.add(link)
            unique.append(link)
    return unique


def article_date(title):
    """从标题("10月16日")推日期;跨年时回退一年(不再硬编码年份)。"""
    m = re.search(r"(\d+)月(\d+)日", title)
    if not m:
        return ""
    month, day = int(m.group(1)), int(m.group(2))
    now = time.gmtime(time.time() + 8 * 3600)  # 北京时间
    year = now.tm_year
    if month > now.tm_mon:
        year -= 1
    return f"{year:04d}-{month:02d}-{day:02d}"


def scrape_yoyapai(limit=0):
    """抓分类页 -> 最新文章 -> 下载最新 Clash 订阅到 output/yoyapai/clash.raw.yaml。"""
    t0 = time.monotonic()
    print("=" * 60)
    print(f"[yoyapai] 获取分类页: {CATEGORY_URL}")
    articles = parse_article_list(fetch(CATEGORY_URL))
    if limit:
        articles = articles[:limit]
    print(f"      -> {len(articles)} 篇文章")
    if not articles:
        raise RuntimeError("分类页未解析到任何文章(页面结构可能已变)")

    print(f"[yoyapai] 并发抓取文章页(并发 {WORKERS})")
    results = []

    def work(a):
        try:
            a = dict(a, node_links=extract_node_links(fetch(a["link"])))
        except Exception as e:  # noqa: BLE001 - 单篇失败不影响整体
            a = dict(a, node_links=[], error=str(e))
        return a

    with futures.ThreadPoolExecutor(max_workers=WORKERS) as ex:
        for i, a in enumerate(ex.map(work, articles), 1):
            status = (f"{len(a['node_links'])} 个链接" if a["node_links"]
                      else f"无链接 {a.get('error', '')}".strip())
            print(f"      {i}. {a['title'][:44]} [{status}]")
            results.append(a)

    latest = results[0]
    yaml_link = next((nl for nl in latest["node_links"] if nl.endswith(".yaml")), "")
    txt_link = next((nl for nl in latest["node_links"] if nl.endswith(".txt")), "")
    if not yaml_link:
        raise RuntimeError("最新文章里没有 .yaml 订阅链接,本次不更新 yoyapai")

    print("[yoyapai] 下载最新订阅")
    resp = requests.get(yaml_link, headers=HEADERS, timeout=60)
    resp.raise_for_status()
    if not resp.content.strip():
        raise RuntimeError("订阅内容为空,本次不更新 yoyapai")
    os.makedirs(os.path.dirname(RAW_PATH), exist_ok=True)
    with open(RAW_PATH, "wb") as f:
        f.write(resp.content)
    print(f"      [OK] {yaml_link} ({len(resp.content)} bytes) -> "
          f"{os.path.relpath(RAW_PATH, ROOT)}")

    data = {
        "title": latest["title"],
        "link": latest["link"],
        "date": article_date(latest["title"]),
        "yaml": yaml_link,
        "txt": txt_link,
    }
    with open(LATEST_JSON, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    print(f"      [OK] latest_urls.json 已更新({data['date']}),"
          f"耗时 {time.monotonic() - t0:.0f}s")


# --------------------------------------------------------------------------
# 入口
# --------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(
        description="爬虫抓取节点（TG 频道 + 网页模糊 + 直连订阅）+ yoyapai 文章抓取")
    ap.add_argument("--limit", type=int, default=0, help="yoyapai 只处理前 N 篇文章")
    ap.add_argument("--seeds", default=DEFAULT_SEEDS, help="爬虫种子配置文件")
    ap.add_argument("--only", default="", help="爬虫只跑某几类种子：tg,web,subscribe")
    ap.add_argument("--seed-limit", type=int, default=0, help="每类种子只取前 N 个（调试）")
    ap.add_argument("--max-nodes", type=int, default=0, help="覆盖 max_output_nodes")
    ap.add_argument("--skip-crawl", action="store_true", help="只跑 yoyapai")
    ap.add_argument("--skip-yoyapai", action="store_true", help="只跑爬虫")
    ap.add_argument("--dry-run", action="store_true", help="只扫页面统计候选，不下载订阅")
    ap.add_argument("-v", "--verbose", action="store_true", help="打印每个种子/订阅的细节")
    args = ap.parse_args()

    global VERBOSE
    VERBOSE = args.verbose

    ok = 0
    fail = []

    if not args.skip_crawl:
        try:
            stats = crawl(args.seeds, only=args.only, limit=args.seed_limit,
                          max_nodes=args.max_nodes, dry_run=args.dry_run)
            if stats.get("dry_run"):
                ok += 1
            elif stats["nodes"]["output"]:
                if publish_clash():
                    print(f"      [PUBLISH] output/{SRC}/clash.yaml 已更新（清洗通过）")
                ok += 1
            else:
                print(f"  [WARN] 爬虫本轮无节点，output/{SRC} 保持上一版")
                fail.append("crawl(无节点)")
        except (Exception, SystemExit) as e:  # noqa: BLE001 - 爬虫失败不影响 yoyapai
            # sanitize 清洗失败走的是 SystemExit，这里一并接住，别把 yoyapai 也带崩
            print(f"  [FAIL] 爬虫抓取失败: {e}")
            fail.append(f"crawl({e})")

    if not args.skip_yoyapai:
        try:
            scrape_yoyapai(args.limit)
            ok += 1
        except (Exception, SystemExit) as e:  # noqa: BLE001 - yoyapai 失败不影响爬虫
            print(f"  [FAIL] yoyapai 抓取失败: {e}")
            fail.append(f"yoyapai({e})")

    print("=" * 64)
    print(f"完成: 成功 {ok} 个任务, 失败 {len(fail)} 个"
          + (f" {fail}" if fail else ""))
    if ok == 0:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
