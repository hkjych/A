节点订阅聚合：**每 4 小时**由 GitHub Actions 抓取多个公开来源，清洗、去重、用 mihomo 内核实测后发布。

- 单来源订阅：每个来源一个 `output/<来源>/clash.yaml`
- **爬虫订阅 T**：`scripts/scraper.py` 抓 Telegram 频道 + 网页模糊 + 直连订阅，抓到的全部节点清洗后发布到 `output/T/clash.yaml`
- **A 精选**：`output/A/a.yaml`（Clash），所有来源合并、去重，只有通过可达性与测速的节点才会留下；同目录的 `a.json`（sing-box 节点清单）与 `a.txt`（base64 订阅）都由它派生
- **sing-box 版**：`output/A/a.json`，只对 A 精选生成，由同目录 `a.yaml` 逐条节点翻出来（只要 `outbounds` + `endpoints`）
- **分享链接订阅 a.txt**：`output/A/a.txt`，把 A 精选逐条翻成 ss / vmess / vless / trojan / hysteria2 / tuic / anytls / http / socks5 分享链接（一行一个，整份 base64），可直接当订阅地址喂给别的客户端；由 `scripts/clash_to_sub.py` 生成，每轮跟着产物一起提交
- **X 精品子集**：`output/X/x.yaml` / `x.json` / `x.txt`，只从 A 里挑出高速（`[⚡…]`）与优质（`[🏅…]`）节点，由 `scripts/extract_best.py` 生成，后两份用同一套转换脚本；不测速（`--merge-only`）时抽不出节点，保留上一版

产物（`output/A/a.yaml` 与 `output/X/x.yaml`）都带 `mihomo -t` 内核门禁，过不了的配置不会发布。

## 一轮是怎么跑的

0. **前置** 静态自检（`scripts/*.py` 语法 + `sources.SOURCES` / `FETCH_URLS` 格式）；装 mihomo / sing-box 内核（SHA256 校验，地理库走 Actions 缓存）；确保 release `test` 的 20MB 测速文件存在（失败只跳过，测速自动只用 Cloudflare）
1. **抓取（四路并行）** 一个 step 里并发跑四个互不相干的进程：`scraper.py --skip-yoyapai`（爬虫：TG 频道 + 网页模糊 + 直连订阅 → `output/T`）、`scraper.py --skip-crawl`（yoyapai 文章页 → `output/yoyapai`）、`fetch_sources.py`（固定订阅）、`scrape_page_sources.py`（每日文章页来源）。四路写的是不同目录，总耗时＝最慢的那个而不是四个相加；各自记日志，跑完按固定顺序打印，谁失败单独发一条 warning
2. **清洗** `scripts/sanitize.py`：控制字符、垃圾顶层键、重名、悬空引用、节点名去网址、老字段翻译（`fingerprint`→`client-fingerprint`、REALITY 补 TLS、非法 alpn 丢弃）
3. **内核门禁** 每个来源单独 `mihomo -t`，通过才替换已发布文件，否则保留上一版；随后 `scripts/check_sources.py` 复核 `output/` 与 `sources.py` 来源清单一致（已下线来源 `RETIRED` 只告警）
4. **合并** `scripts/test_nodes.py`：A 精选做可达性 + 20MB 测速（并发 / 超时见「手动触发」；手动触发可 `--no-delay` / `--no-speed` / `--merge-only`）；写出的文件是 `output/A/a.yaml`。随后 `scripts/extract_best.py` 从它挑出带 `⚡`／`🏅` 标记的节点生成 `output/X/x.yaml`
5. **校验 A** `mihomo -t` 再验一遍 `output/A/a.yaml` 与 `output/X/x.yaml`
6. **端口审计** `scripts/audit_ports.py --strict`：端口必须在 1..65535（sing-box 的 `server_port` 是 uint16）
7. **转 sing-box** `scripts/clash_to_singbox.py --nodes-only`：把 A 的 `a.yaml` 翻成同目录 `a.json`（X 的 `x.yaml` → `x.json`），先过端口审计再 `sing-box check`，任一不过就保留上一版并把本轮记失败
8. **出链接订阅** `scripts/clash_to_sub.py`：再把 A 的 `a.yaml` 翻成同目录 `a.txt`（X 的 `x.yaml` → `x.txt`；一行一个分享链接，整份 base64）；一个节点都翻不出来就保留上一版
9. **结果汇总** 每份 `output/*/clash.yaml`、`output/A/a.yaml`、`output/X/x.yaml` 及对应 sing-box 清单（`box.json`、`a.json`、`x.json`）的节点数、大小写进 Actions 运行摘要（`$GITHUB_STEP_SUMMARY`）
10. **提交** `git add -A output/` → commit「update: YYYY-MM-DD 节点订阅」→ rebase + push 重试 3 次（手动触发 `dry_run=true` 时不提交）
11. **记账** 生成 `a.yaml` / `a.json` / `a.txt`（以及 X、各来源同款产物）的三个脚本顺手把节点数写进 `$STATS_FILE`（`scripts/stats.py`，默认 `.cache/stats.json`）；「结果汇总」与 Telegram 通知直接读这份，不再各自解析一遍产物（之前两份各花 40 秒解析 19MB 的 `T/clash.yaml`）
12. **Telegram 通知** `if: always()`、`continue-on-error: true`：标题 + `X` / `X-box` / `X-sub` / `A` / `A-box` / `A-sub` / `B` / `T` 的节点数与文件大小 + 开始时间（北京，只到分）/ 耗时 + 运行详情链接

## 分组结构

A 精选（以及由它派生的 X）都是「总模式 + 八个出口」。X 里只剩 `⚡`/`🏅` 那批节点，所以各出口里自然也只含这些节点。

| 分组 | 类型 | 说明 |
|------|------|------|
| 🔰 总模式 | select | **唯一入口，规则 `MATCH` 指向它**；内含下面全部出口，**默认选「♻️ 自动选择」** |
| 🚀 手动选择 | select | 收**全部节点**：`include-all-proxies`，点开就是完整节点清单 |
| 🏅 优质节点 | select | `include-all-proxies` + `filter: 🏅`；速度达标且延迟合格（与高速互斥，仅精选版） |
| ⚡ 高速节点 | select | `include-all-proxies` + `filter: ⚡`；节点名里带 `⚡` 的就是高速（仅精选版） |
| ♻️ 自动选择 | url-test | 自动挑延迟最低的节点，每 300 秒复测，容差 50ms |
| ⏳ 延迟最低 | url-test | 容差 0，始终钉住当前最快节点 |
| 🔁 故障转移 | fallback | 按顺序尝试，当前节点不可用就换下一个 |
| ⚖️ 负载均衡 | load-balance | 轮询使用全部节点（round-robin） |
| 🇨🇳 国内直连 | select | 国内流量出口，默认 `DIRECT`；想屏蔽国内流量可改选 `REJECT` |

```
rules:
  - GEOIP,CN,🇨🇳 国内直连    # 国内流量默认直连
  - MATCH,🔰 总模式          # 其余全部走总模式,总模式默认选自动选择
```

「总模式」的第一项就是默认值，所以客户端首次导入即是**自动选择**；想换策略在它里面点一下即可，不用改订阅。

### 分组不重复列节点

除总模式与国内直连外，所有出口都写成 `include-all-proxies: true`，由内核在加载时把同一批节点收进来；高速/优质再用 `filter` 按名字里的 `⚡`/`🏅` 标记二次筛选。这样 `clash.yaml` 里不会出现「同一份节点清单抄五遍」，文件体积和维护成本都降下来。

节点名格式：`[测速标记] 国旗+国家码+三位编号`，例如：

```
[⚡109.9MB/s] 🇯🇵JP001      高速（速度 > 阈值）
[🏅87.1MB/s] 🇯🇵JP002       优质（速度达标且延迟合格）
[12.3MB/s]   🇺🇸US001       测过速但不在上两档
[测速失败]   🇭🇰HK001
[未测速]     🌐UN001         认不出国家的归到 UN
```

- 编号在**同一国家内**从 001 开始，按实测速度从上到下排，所以编号就是该国排名；
- 名字里的 URL 编码（`%E9%A6%99%E6%B8%AF`）会被还原成可读文本（`香港`）；
- 全文件字符串都会做 URL 解码（含多层编码）与 mojibake 修复；`path` 也解，`Host`/`server`/密码类字段保持原样；
- `sni` 只允许主机名或 IP，带 `https://`、`%`、空格、emoji 的脏值整条丢弃（这类节点本来也握不上手）；

- 名字里不再出现日期、时间、网址、上游 ID；
- `⚡`/`🏅` 同时是分组 `filter` 的依据，`strip_annotation()` 能把整段前缀剥掉。


### 国家只体现在节点名

分组不再按国家拆分：`🚀 手动选择` 里就是全部节点，`🔰 总模式` 里是八个固定出口。
国家信息只用在命名上（`🇯🇵JP001`），判定顺序是：**服务器 IP 归属地 → 名字里的国旗/中文国名/两字母代码 → UN**。
归属地用离线库 `dbip-country-ipv4.csv`（约 10MB，缓存在 `.cache/geo` 跟着 Actions 缓存走），
域名型 `server` 先批量解析成 IP（128 并发、单次 1.5s、总预算 90s），超时就退回名字判定。

### 节点名规则

节点名里一律不带网址、日期与时间：清洗时会把 `yoyapai.com`、`t.me/xxx`、`2026-10.15更新`、`14:30` 这类片段删掉，并清掉因此悬空的分隔符与括号。想确认订阅新鲜度，看仓库的提交时间即可。


## sing-box 版（a.json）

`output/A/` 里的 `a.yaml` 会翻成同目录的 `a.json`（`output/X/x.yaml` → `x.json` 同理）：
文件只有 `outbounds` 和 `endpoints` 两层，`proxies` 里每条节点一个出站，`tag` 沿用节点名，
wireguard 节点落在 `endpoints`。

- 不写 `log` / `dns` / `inbounds` / `route` / 分组：这份文件当节点清单用。
- `tls`：`tls: true` 或 `reality-opts` 才输出；`skip-cert-verify` → `insecure: true`；
  source 没给 sni 时 `server_name` 直接写 `server`。reality 会带 `utls`（缺指纹补 chrome）。
- `username` / `password` 原样搬过去（source 里写字面量 `null` 就还是 `"null"`）。
- 支持 ss / vmess / vless / trojan / hysteria / hysteria2 / tuic / anytls / http / socks5 / wireguard；
  `ssr`、`mieru`、`vless+xhttp`、老式 vmess（`alterId≠0`）在 sing-box 里没有对应实现，会被跳过并计数。
- 生成后跑 `sing-box check`，不过就不覆盖上一版（保留旧 `a.json`）；没装上内核时只跳过校验。
- 还想要一份能直接跑的完整配置（tun + mixed 入站、DNS、分组、分流），
  去掉 `--nodes-only` 跑一次即可，本地自用，不进仓库。


## 分享链接订阅（a.txt）

`output/A/a.txt` 与 `A/a.yaml` 是同一批节点、同一顺序、同一名字，只是换成分享链接：
一行一个 `ss://` / `vmess://` / `vless://` / `trojan://` / `hysteria2://` / `tuic://` / `anytls://` / `http://`（带 `tls` 的写 `https://`） / `socks5://`，
节点名放在 `#` 后做 percent-encoding；整份再 base64（标准字母表、不带换行），

- `ssr`、`hysteria`（v1）的链接格式各家不一，不生成，跳过并计数；
- 缺 `server` / `port` 的节点跳过；单个节点转换异常只记一条计数，不影响整份；
- `--min 1`：一个节点都翻不出来时不写文件，保留上一版；
- 生成失败只记警告，不影响 A 的 `a.yaml` / `a.json` 的发布；
- 想本地看明文链接：加 `--plain`，输出不编码的 URI 列表。

`output/X/x.txt` 同法由 `x.yaml` 生成（`--min 1`），规则与这份完全一样。


## X 精品子集（x.yaml / x.json / x.txt）

`output/X/` 是从 A 里再摘出来的一份「精品小订阅」：节点、顺序、名字与 A 完全一致，只是把普通节点剔掉了。

- `x.yaml`：Clash 配置，由 `scripts/extract_best.py output/A/a.yaml -o output/X/x.yaml` 生成。
  只保留节点名以 `[⚡`（高速：测速 > `--fast-threshold`，workflow 里是 2.0 MB/s）或 `[🏅`（优质：>= `--quality-min-speed` 1.0 MB/s 且延迟 <= `--quality-max-delay` 1500ms）开头的节点；
  顶层键照抄 A（`mixed-port`、`allow-lan`、`mode`、`log-level`、`ipv6`、`external-controller`），`rules` 沿用 A，`proxy-groups` 由 `test_nodes.build_groups` 按这批节点重算（高速 / 优质两组按标记分开）。
- `x.json`：`clash_to_singbox.py --nodes-only` 转出的 sing-box 节点清单（只有 `outbounds` + `endpoints`，tag 沿用节点名）。
- `x.txt`：`clash_to_sub.py` 转出的 base64 分享链接订阅。

门禁与 A 同一条流水线：`mihomo -t` 校验 `x.yaml`、端口审计（`clash` 与 `x.json` 都过）、`sing-box check`（`x.json`）；
`x.json` 会跳过 sing-box 不支持的节点（`ssr`、`vless+xhttp` 等），所以出站数比 `x.yaml` 少几个；`x.txt` 同样跳过 `ssr` / `hysteria`。

- 一个 `⚡`/`🏅` 节点都没抽到时 `extract_best.py` 退出码 4（加 `--allow-empty` 才写空壳），workflow 只记一条 warning、保留上一版 X，不挡 A 的发布；
  不测速模式（`--merge-only` / `--no-speed`）下 A 没有速度标记，正是这种情况。
- 不设 `--fast-threshold` 等参数时用默认值；workflow 里 A 的 `--fast-threshold 2.0` 与 X 用到的 `[⚡` 标记是同一套口径（标记写在 A 的节点名里，X 只认前缀）。


## 目录结构

```
scripts/
  sources.py               # 来源清单 + GitHub 镜像支持
  scraper.py               # 爬虫（TG 频道 + 网页模糊 + 直连订阅 → output/T）+ yoyapai 文章
  t_sources.yaml           # 爬虫种子（TG 频道 + 直连订阅 + 网页）
  fetch_sources.py         # 抓固定订阅（含分享链接转 Clash、内容自检、失败重试）
  page_sources.py          # 页面型来源解析器（nodetoolbox）
  scrape_page_sources.py   # 抓页面型来源的每日订阅
  uri_to_clash.py          # ss/vmess/vless/trojan/hysteria2/tuic → Clash proxies
  audit_ports.py           # 端口审计（1..65535）：clash 配置 / sing-box json 门禁
  ip_country.py            # 离线 IP → 国家（dbip-country-ipv4.csv，节点命名用）
  sanitize.py              # 清洗 + 名称唯一性 + 字段规范化 + 内核门禁
  test_nodes.py            # 合并 / 测速 / 生成 A（支持 --merge-only、--no-delay）
  extract_best.py          # 从 A 的 a.yaml 抽 ⚡/🏅 节点生成 X/x.yaml（--allow-empty 才允许空壳）
  list_inputs.py           # 列出可参与合并的已发布订阅（跳过已下线目录）
  check_sources.py         # 校验 output/ 与来源清单一致
  ensure_speedtest_asset.sh# 确保 release:test 的 20MB 测速文件存在
  install_mihomo.sh        # 取最新 mihomo 并校验 SHA256 + 预热地理库
  clash_to_singbox.py      # clash 配置 → sing-box json（a.yaml→a.json、x.yaml→x.json；--nodes-only 出节点清单）
  clash_to_sub.py          # clash 配置 → 分享链接订阅 a.txt / x.txt（base64，一行一个 URI）
  stats.py                 # 产物节点数记账（生成时写一笔，汇总/通知直接读）
  yload.py                 # 快速 YAML 载入（优先 CSafeLoader，认不出再退回 safe_load）
  local_test_cn.py         # 国内网络本地测试入口（抓取→清洗→实测→output/A/a-cn.yaml，不入库）
  make_speedtest_file.py   # 生成 20MB 测速文件（20,000,000 字节，release:test）
  install_singbox.sh       # 取最新 sing-box 内核（校验 a.json / x.json 等 sing-box 清单）
  mihomo.sha256            # 离线兜底校验和
  singbox.sha256           # sing-box 离线兜底校验和
  me.md                    # 本文
requirements.txt           # Python 依赖
.github/workflows/scrape.yml
```

## 手动触发

Actions → 定时抓取清洗节点 → Run workflow：

| 参数 | 默认 | 说明 |
|------|------|------|
| `dry_run` | false | 只生成不提交 |
| `test_latency` | true | false = 跳过延迟测试 |
| `test_bandwidth` | true | false = 跳过 20MB 测速 |

两个都设 false 时，A 精选退化为「直接合并」（不测延迟与速度）；这时 A 里没有 `⚡` / `🏅` 标记，`extract_best.py` 抽不出节点，X 保留上一版。

节点测试的三个耗时常数在 workflow 顶层的 `env` 里（2026-12-18 调优后的当前值）：

| 变量 | 当前值 | 说明 |
|------|------|------|
| `DELAY_CONCURRENCY` | 384 | 可达性/延迟测试并发；8 万多个待测节点按 128 并发要跑约 16 分钟，384 并发实测约 6 分钟 |
| `SPEED_CONCURRENCY` | 192 | 测速并发（同时下载的节点数）；6000 节点约从 47 批降到 32 批 |
| `SPEED_MAX_NODES` | 6000 | 最多测速多少个节点（0＝全部可达节点） |

命令行里还固定带着 `--timeout-ms 4500`、`--speed-timeout 4`、`--speed-latency-timeout 2`、`--fast-threshold 2.0`、`--speed-bytes 20000000`。

调高 `DELAY_CONCURRENCY` 能近似按比例缩短延迟测试，但并发过高会让一部分本来可用的节点超时被误杀，改之前先手动跑一次对比「可达节点: X/Y」。

## 本地运行

```bash
pip install -r requirements.txt
bash scripts/install_mihomo.sh                  # 取最新内核
python scripts/scraper.py                       # 爬虫(TG+网页) + yoyapai（缺 bs4 时 pip install -r requirements.txt）
python scripts/scraper.py --only subscribe      # 只跑直连订阅（tg,web,subscribe）
python scripts/scraper.py --skip-crawl          # 只跑 yoyapai
python scripts/fetch_sources.py                 # 固定订阅
python scripts/scrape_page_sources.py           # 页面型来源
for f in output/*/clash.raw.yaml; do
  src=$(basename "$(dirname "$f")")
  python scripts/sanitize.py "$f" "output/$src/clash.yaml" --source "$src" --gate \
    --mihomo "$MIHOMO_BIN" --mihomo-dir "$MIHOMO_DIR"
done
python scripts/test_nodes.py $(python scripts/list_inputs.py) -o output/A/a.yaml

# 抽精品子集 X（高速 ⚡ + 优质 🏅）
python scripts/extract_best.py output/A/a.yaml -o output/X/x.yaml

# 生成 sing-box 节点清单（有内核时顺便校验）
bash scripts/install_singbox.sh
python scripts/clash_to_singbox.py output/A/a.yaml -o output/A/a.json --nodes-only

# 生成分享链接订阅（base64，一行一个 URI，可直接当订阅地址）
python scripts/clash_to_sub.py output/A/a.yaml -o output/A/a.txt

# X 的三份同理：x.yaml → x.json / x.txt
python scripts/clash_to_singbox.py output/X/x.yaml -o output/X/x.json --nodes-only
python scripts/clash_to_sub.py output/X/x.yaml -o output/X/x.txt
```

## 说明

- 所有节点来自公开来源，仅做聚合与清洗，不保证可用性与安全性。
- 已下线的来源目录会被 `check_sources.py` 记为告警（`RETIRED`），不再参与合并。
- mihomo / sing-box 内核每轮取最新 release（SHA256 校验，离线时用 `mihomo.sha256` / `singbox.sha256` 兜底）；地理库（MMDB / geosite）首轮预热后走 Actions 缓存；每次发布都用真实内核 `mihomo -t` 校验。
- 每轮跑完会发一条 Telegram 通知：标题 + `X` / `X-box` / `X-sub` / `A` / `A-box` / `A-sub` / `B` / `T` 的节点数与文件大小 + 开始时间（北京，只到分）/ 耗时 + 运行详情链接；节点数取生成阶段记下的统计（不重新解析产物），查不到才按行扫兜底；没配 `TELEGRAM_BOT_TOKEN` / `TELEGRAM_CHAT_ID` 就跳过，通知失败不影响发布。

