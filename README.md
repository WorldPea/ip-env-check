# IP 环境一键检测（本地版）

## 启动方式

- **macOS**：安装 Node.js 18+ 后，双击 `一键检测.command`。
- **Windows**：安装 Node.js 18+ 后，双击 `一键检测.bat`，或者在目录中执行 `npm start`。
- **iPhone / Android**：当前版本不支持，见下方「手机端」。

启动后会运行仅监听 `127.0.0.1` 的本地服务，并在浏览器打开自动检测页面，测出参考检测页截图里的全部字段。需要网络连接（IP 信誉数据必须在线查询，不能完全离线）。关闭终端窗口或按 `Ctrl+C` 可停止服务。

![检测界面示例（IP、归属地和运营商已替换为文档示例值）](preview.png)

示例图按当前 Chrome 与 Terminal 的环境生成并脱敏。Chrome 的 `navigator.languages = en-US,en,zh-CN`，`Intl locale = en-US`；从 Terminal 启动本地服务时 Node 继承 `LANG=zh_CN.UTF-8`，所以「终端 Intl locale」是 `zh-CN`。两者可以不同，顶部总评会同时考虑它们。

## 与参考检测页的关系

本地版保留了参考检测页的字段、显示顺序和浏览器端「本地环境暴露」的评分规则。IP 信誉类字段由公开数据源重新实现，不是参考站的后端；因此结果可能和参考站略有差异。如果只认参考站自己的判定，仍应使用参考站。

## 参考检测页做了什么

2026-12-16 审阅参考检测页线上前端包（`network-detection` 路由）得到的结论：

1. 页面打开后在 `useEffect` 里自动检测。
2. 浏览器端执行 `RTCPeerConnection`：使用 `stun:stun.l.google.com:19302` 和 `stun:stun.cloudflare.com:3478`，创建 DataChannel 和 Offer，监听 ICE candidate 的 2 秒窗口，用正则提取候选里的 IPv4 / IPv6（忽略 `.local`）。
3. 动态加载 FingerprintJS v5.2.0，取 `visitorId`。它不显示在截图里，但会随请求发送。
4. 读取 `Intl.DateTimeFormat().resolvedOptions().timeZone`、`.locale`、`navigator.languages` 和 `new Date().getTimezoneOffset()`，计算「本地环境暴露」：

   | 检查项 | 命中条件 | 权重 |
   | --- | --- | ---: |
   | 系统时区 | `Asia/Shanghai`、`Asia/Urumqi`、`Asia/Chongqing`、`Asia/Chungking`、`Asia/Harbin`、`Asia/Kashgar` 之一 | 35 |
   | 浏览器语言 | `navigator.languages[0]` 以 `zh-cn` 开头或包含 `zh-hans` | 30 |
   | Intl locale | `Intl.DateTimeFormat().resolvedOptions().locale` 同上 | 20 |
   | 时区偏移 | `getTimezoneOffset() === -480`（UTC+8） | 15 |

   总分 ≤30 为低，≤60 为中，>60 为高。截图中 `Intl locale = zh-CN` 加 20，`时区偏移 = UTC+8` 加 15，共 35 分，因此得到「中风险 · 可用但建议最佳化」。注意它只看浏览器语言列表的第一项，`zh-CN` 排在 `en-US` 后面时不算命中。
5. 向站点的检测接口发送 POST 请求，请求体是 `{ client_signals: { timezone, languages, webrtc_ips, fingerprint_id, user_agent, local_exposure } }`，请求头带登录后的 `accessToken`（以及可能的 `X-Client-ID`）。
6. 服务端返回 IP、归属地、ASN、7 个网络项（IP 类型、代理识别、风险评分、近期滥用、WebRTC 泄露、时区一致、语言一致）、`local_exposure` 和 `overall_level`。前端的「继续订阅」只是在 `high` / `critical` 时上报一次 `network_risk_continued` 事件，然后跳订阅页，不阻止继续。
7. 通用 Axios 拦截器还会把接口日志发到站点自己的日志网关；请求体（含 `fingerprint_id`、浏览器信号）和响应体在日志中。`accessToken` 请求头不在其允许记录的 header 白名单里。本地版不加载 FingerprintJS、不发日志、也不联系参考站点。

后端源码看不到，无法确认它具体用了哪几家 IP 情报库和权重。可以观察到：

- 对实际 IP 回查时，归属城市、ASN、运营商等字段与 `freeipapi.com` 的返回一致。
- 用公开数据源回查时，`proxycheck.io` 返回的 `type`、`risk`、`proxy` 与页面里的「IP 类型」「风险评分」「代理识别」字段能够对应。
- `recent_abuse` 是 IPQualityScore 的字段名，但本地版用无需密钥的 ISC SANS 公开数据代替「近期滥用」。

## 本地版的数据来源

| 检测项 | 本地版来源 |
| --- | --- |
| IP、归属地、ASN、运营商、可用时区 | `freeipapi.com`（失败时回退到 `ipify.org` + `ipwho.is`） |
| IP 类型、代理识别、风险评分 | `proxycheck.io` |
| 近期滥用 | `isc.sans.edu` |
| WebRTC、系统时区、浏览器语言、Intl locale、时区偏移 | 当前浏览器，本地 JS 计算 |
| 「语言一致」的国家语言集合 | `country-languages.json`，由 mledoze/countries 数据集生成 |

这套本地规则是明确的复刻口径：`Business`/`Corporate` → 企业宽带，住宅宽带不标异常；风险分本地以 40、70 分层；风险源不可用时给保守的中风险并显示降级提示。它不是参考页面的隐藏阈值。

## Claude Code 本机环境

页面下半部分展示「Claude Code 本机环境」明细，直接检查实际会跑 Claude Code 的本机配置，而不只看浏览器。顶部现在只有一个总评：网络、浏览器本地环境和 Claude Code 本机环境中任一项出现需处理项，总评至少显示中风险；各分区只作明细，不再单独给出第二套结论。

- 读取 `~/.claude/settings.json`、`settings.local.json` 的 `env`：HTTP(S)_PROXY、NO_PROXY、TLS 校验开关、自定义 Base URL；只展示脱敏后的 host / port。
- 运行 `claude --version` 和 `claude auth status --json`，只保留版本、登录状态、登录方式与 apiProvider，不展示邮箱、组织、token。
- 通过 Claude Code 配置的代理查询 `api.ipify.org`，与终端直连出口比较；再用不带凭据的 GET 探测 `api.anthropic.com/v1/messages`，确认 API 路径可达。匿名 GET 返回 405 是预期结果。
- 从当前浏览器直连 `freeipapi.com` 得到浏览器出口，与终端出口比较，用来发现浏览器和 CLI 分流不一致。
- 读取 Node 进程的 Intl locale / timezone / LANG，以及 macOS 的 `AppleLocale`、`AppleLanguages`，与出口国家比较。
- 对每项给出红、黄、绿状态与简短建议。

「终端 Intl locale / 时区」取自启动本地服务的 Node 进程。用 `.command` / `.bat` 从系统终端启动，或从其他终端、IDE 启动，继承的 `LANG` 可能不同，这一项也会随之变化。

这些检查只用本机设置和公开接口，不会把 Claude Code 登录凭据发送到任何地方。代理探测依赖系统自带的 `curl`（macOS 和 Windows 10+ 都有）；匿名 API 探针只说明网络路径可达，不代表账号状态。

例如：如果 Claude Code 使用 firstParty 登录、HTTP(S) 代理一致、TLS 校验开启，并且终端、代理和浏览器出口相同，这些项目会显示为绿色；如果 macOS 的系统区域仍是中国、而出口国家不是中国，系统区域项会显示为黄色提示。

系统区域与出口地区不同时，提示会建议把 macOS 的地区和首选语言调整为节点所在地（例如在「系统设置 → 通用 → 语言与地区」中调整），重启后重新检测。这是环境一致性的提示，不是 Claude Code 的官方判定；调整会改变系统界面语言和格式，所以工具不会自动修改。

另外，参考页面的本地规则会把**任何 UTC+8**都记 15 分异常，但马来西亚、新加坡等也是 UTC+8。代码和页面都会提示不要为了清零而修改真实时区；时区与出口一致更重要。

`preview.png` 是视觉示例，IP、归属地和运营商已替换成文档保留段的示例值，不代表真实检测结果。

## 文件

- `server.mjs`：本地 HTTP 服务、公开 IP 情报查询、Claude Code 本机配置与代理路径探测
- `index.html`、`style.css`、`app.js`：页面与浏览器信号检测
- `country-languages.json`：国家 → 语言代码
- `一键检测.command`：macOS 双击入口
- `一键检测.bat`：Windows 双击入口

## 命令行

```bash
cd /path/to/ip-env-check
node server.mjs               # 自动打开 Chrome
node server.mjs --no-open     # 不打开浏览器，只启动本地服务
```

端口默认随机、只绑定 `127.0.0.1`；需要固定端口时用 `PORT=8787 node server.mjs --no-open`。

## 手机端

当前版本依赖电脑上运行的 Node.js 本地服务，服务也只监听 `127.0.0.1`。iPhone 和 Android 都不能直接运行这套脚本，手机浏览器也无法访问电脑的 `127.0.0.1`。

如果要在手机上直接使用，需要另做适配：要么让手机浏览器访问电脑的局域网地址（同时让服务按访问者的 IP 查询），要么改造成不依赖本地 Node 服务的静态网页版并部署到 HTTPS。
