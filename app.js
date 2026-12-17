const NETWORK_ORDER = [
  "ip_type",
  "proxy_detection",
  "risk_score",
  "recent_abuse",
  "webrtc_leak",
  "timezone_match",
  "language_match",
];

const LOCAL_ORDER = [
  "sys_timezone",
  "browser_lang",
  "intl_locale",
  "timezone_offset",
];

const CLAUDE_ORDER = [
  "claude_code",
  "claude_api_entry",
  "claude_proxy",
  "claude_tls",
  "claude_proxy_egress",
  "claude_browser_egress",
  "claude_terminal_timezone",
  "claude_terminal_locale",
  "claude_system_locale",
  "claude_api_probe",
];

const LABELS = {
  ip_type: "IP 类型",
  proxy_detection: "代理识别",
  risk_score: "风险评分",
  recent_abuse: "近期滥用",
  webrtc_leak: "WebRTC 泄露",
  timezone_match: "时区一致",
  language_match: "语言一致",
  sys_timezone: "系统时区",
  browser_lang: "浏览器语言",
  intl_locale: "Intl locale",
  timezone_offset: "时区偏移",
  claude_code: "Claude Code",
  claude_api_entry: "API 入口",
  claude_proxy: "Claude Code 代理",
  claude_tls: "TLS 校验",
  claude_proxy_egress: "代理出口",
  claude_browser_egress: "浏览器出口",
  claude_terminal_timezone: "终端时区",
  claude_terminal_locale: "终端 Intl locale",
  claude_system_locale: "系统区域 / 语言",
  claude_api_probe: "Claude API 可达性",
};

const BANNERS = {
  loading: ["正在检测网络环境", "预计 2-3 秒完成"],
  safe: ["低风险 · 网络环境正常", "目前代理环境适合使用 Claude"],
  moderate: ["中风险 · 可用但建议优化", "检测到部分异常，建议调整后使用"],
  high: ["高风险 · 不建议使用", "Claude 对此类网络环境敏感，易触发风控"],
};

const CHINA_TIMEZONES = new Set([
  "Asia/Shanghai",
  "Asia/Urumqi",
  "Asia/Chongqing",
  "Asia/Chungking",
  "Asia/Harbin",
  "Asia/Kashgar",
]);

const STUN_SERVERS = [
  "stun:stun.l.google.com:19302",
  "stun:stun.cloudflare.com:3478",
];

const LEVEL_RANK = { safe: 0, moderate: 1, high: 2 };

const dom = {
  banner: document.querySelector("#banner"),
  bannerTitle: document.querySelector("#banner-title"),
  bannerSubtitle: document.querySelector("#banner-subtitle"),
  degraded: document.querySelector("#degraded"),
  ipInfo: document.querySelector("#ip-info"),
  network: document.querySelector("#network"),
  local: document.querySelector("#local"),
  localTip: document.querySelector("#local-tip"),
  claude: document.querySelector("#claude"),
  claudeAdvice: document.querySelector("#claude-advice"),
  retry: document.querySelector("#retry"),
  copy: document.querySelector("#copy"),
};

let countryLanguages = {};
try {
  const response = await fetch("/country-languages.json", { cache: "no-store" });
  if (response.ok) countryLanguages = await response.json();
} catch (error) {
  console.error("读取国家语言数据失败", error);
}

let runId = 0;
let latestReport = null;
let loading = false;

function setBanner(tone, title, subtitle) {
  dom.banner.dataset.tone = tone;
  dom.bannerTitle.textContent = title;
  dom.bannerSubtitle.textContent = subtitle;
}

function makeRow(item) {
  const row = document.createElement("div");
  row.className = `row${item.status === "abnormal" ? " abnormal" : item.status === "warn" ? " warn" : ""}`;
  row.dataset.dimension = item.dimension ?? "";

  const label = document.createElement("span");
  label.className = "row-label";
  label.textContent = item.label;

  const valueWrap = document.createElement("span");
  valueWrap.className = "row-value-wrap";

  const value = document.createElement("span");
  value.className = "row-value";
  value.textContent = item.value;

  const dot = document.createElement("span");
  dot.className = "dot";
  dot.dataset.status = item.status;
  dot.setAttribute("aria-hidden", "true");

  valueWrap.append(value);
  if (item.status) valueWrap.append(dot);
  row.append(label, valueWrap);
  return row;
}

function renderRows(container, items) {
  container.replaceChildren(...items.map(makeRow));
}

function placeholderRows(dimensions, value = "检测中…") {
  return dimensions.map((dimension) => ({
    dimension,
    label: LABELS[dimension],
    value,
    status: "pending",
  }));
}

function showLoading() {
  dom.degraded.hidden = true;
  dom.localTip.hidden = true;
  dom.claudeAdvice.hidden = true;
  dom.claudeAdvice.replaceChildren();
  dom.copy.disabled = true;
  dom.retry.disabled = true;
  setBanner("loading", ...BANNERS.loading);
  renderRows(dom.ipInfo, [
    { label: "IP 地址", value: "—", status: "pending" },
    { label: "归属地", value: "—", status: "pending" },
    { label: "ASN", value: "—", status: "pending" },
  ]);
  renderRows(dom.network, placeholderRows(NETWORK_ORDER));
  renderRows(dom.local, placeholderRows(LOCAL_ORDER, "等待中"));
  renderRows(dom.claude, placeholderRows(CLAUDE_ORDER, "等待中"));
}

function isZhCnLike(value) {
  const text = String(value || "").toLowerCase();
  return text.startsWith("zh-cn") || text.includes("zh-hans");
}

function formatTimezoneOffset(offsetMinutes) {
  const hours = -offsetMinutes / 60;
  const sign = hours >= 0 ? "+" : "-";
  const absolute = Math.abs(hours);
  return `UTC${sign}${Number.isInteger(absolute) ? absolute : absolute.toFixed(1)}`;
}

// 这些规则与参考页面前端里的本地评分一致：
// 时区 35、首语言 30、Intl locale 20、UTC+8 偏移 15。
function collectLocalExposure() {
  let timezone = "";
  let locale = "";
  try {
    const resolved = Intl.DateTimeFormat().resolvedOptions();
    timezone = resolved.timeZone || "";
    locale = resolved.locale || "";
  } catch {
    // 个别环境会禁用 Intl。
  }

  const languages = Array.from(navigator.languages || []);
  const timezoneOffset = new Date().getTimezoneOffset();
  const firstLanguage = languages[0] || "";

  const findings = [
    {
      dimension: "sys_timezone",
      label: LABELS.sys_timezone,
      value: timezone || "unknown",
      matched: CHINA_TIMEZONES.has(timezone),
      weight: 35,
    },
    {
      dimension: "browser_lang",
      label: LABELS.browser_lang,
      value: languages.length ? languages.join(", ") : "unknown",
      matched: isZhCnLike(firstLanguage),
      weight: 30,
    },
    {
      dimension: "intl_locale",
      label: LABELS.intl_locale,
      value: locale || "unknown",
      matched: isZhCnLike(locale),
      weight: 20,
    },
    {
      dimension: "timezone_offset",
      label: LABELS.timezone_offset,
      value: formatTimezoneOffset(timezoneOffset),
      matched: timezoneOffset === -480,
      weight: 15,
    },
  ].map(({ matched, weight, ...finding }) => ({
    ...finding,
    status: matched ? "abnormal" : "normal",
    weight,
  }));

  const score = findings
    .filter((finding) => finding.status === "abnormal")
    .reduce((sum, finding) => sum + finding.weight, 0);
  const level = score <= 30 ? "safe" : score <= 60 ? "moderate" : "high";

  return { timezone, locale, languages, findings, score, level };
}

function extractIp(candidateLine) {
  if (!candidateLine || candidateLine.includes(".local")) return null;
  const match = candidateLine.match(
    /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}|(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4})\b/,
  );
  return match ? match[0] : null;
}

async function collectWebrtcIps(timeoutMs = 2000) {
  let connection;
  try {
    connection = new RTCPeerConnection({
      iceServers: STUN_SERVERS.map((urls) => ({ urls })),
    });
  } catch {
    return [];
  }

  return new Promise((resolve) => {
    const ips = new Set();
    let finished = false;
    const finish = () => {
      if (finished) return;
      finished = true;
      clearTimeout(timer);
      try {
        connection.close();
      } catch {
        // 连接可能已经关闭。
      }
      resolve(Array.from(ips));
    };
    const timer = setTimeout(finish, timeoutMs);

    connection.onicecandidate = (event) => {
      if (!event.candidate) {
        finish();
        return;
      }
      const ip = extractIp(event.candidate.candidate);
      if (ip) ips.add(ip);
    };

    try {
      connection.createDataChannel("network-detection");
      connection
        .createOffer()
        .then((offer) => connection.setLocalDescription(offer))
        .catch(finish);
    } catch {
      finish();
    }
  });
}

function localizedCountryName(countryCode, fallback) {
  if (!countryCode) return fallback || "未知";
  try {
    return (
      new Intl.DisplayNames(["zh-CN"], { type: "region" }).of(countryCode) ||
      fallback ||
      countryCode
    );
  } catch {
    return fallback || countryCode;
  }
}

async function getBrowserGeo(timeoutMs = 12_000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch("https://freeipapi.com/api/json/", {
      cache: "no-store",
      signal: controller.signal,
    });
    if (!response.ok) return null;
    const data = await response.json();
    return data?.ipAddress ? data : null;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

function describeIpType(type) {
  if (!type) return null;
  const labels = {
    business: "企业宽带",
    corporate: "企业宽带",
    residential: "住宅宽带",
    hosting: "机房 / 托管",
    "data center": "机房 / 托管",
    university: "教育网络",
    government: "政府网络",
    military: "军事网络",
    public: "公共网络",
  };
  return labels[type.toLowerCase()] || type;
}

function buildNetworkFindings(remote, local, webrtcIps) {
  const network = remote.network || {};
  const countryName = localizedCountryName(
    remote.ip.country,
    remote.ip.country_name || remote.ip.country,
  );

  const findings = [];

  const typeLabel = describeIpType(network.type);
  const residential =
    network.type && ["residential"].includes(network.type.toLowerCase());
  findings.push({
    dimension: "ip_type",
    label: LABELS.ip_type,
    value: typeLabel || "未知",
    status: typeLabel ? (residential ? "normal" : "abnormal") : "unknown",
  });

  const proxyHit = network.proxy === true || network.vpn === true;
  findings.push({
    dimension: "proxy_detection",
    label: LABELS.proxy_detection,
    value: proxyHit ? "命中已知代理 / VPN 库" : "未命中已知代理 / VPN 库",
    status: proxyHit ? "abnormal" : "normal",
  });

  const hasScore = typeof network.riskScore === "number";
  findings.push({
    dimension: "risk_score",
    label: LABELS.risk_score,
    value: hasScore ? `${network.riskScore} / 100` : "未知",
    status: hasScore ? (network.riskScore >= 40 ? "abnormal" : "normal") : "unknown",
  });

  let abuseValue = "未知";
  let abuseStatus = "unknown";
  if (remote.abuse?.available) {
    const abuseCount = remote.abuse.count || 0;
    const attackCount = remote.abuse.attacks || 0;
    const hasAbuse = abuseCount > 0 || attackCount > 0;
    abuseValue = hasAbuse ? "有记录" : "无记录";
    abuseStatus = hasAbuse ? "abnormal" : "normal";
  }
  findings.push({
    dimension: "recent_abuse",
    label: LABELS.recent_abuse,
    value: abuseValue,
    status: abuseStatus,
  });

  const publicIp = remote.ip.address.toLowerCase();
  const leakedIps = webrtcIps.filter((ip) => ip.toLowerCase() !== publicIp);
  findings.push({
    dimension: "webrtc_leak",
    label: LABELS.webrtc_leak,
    value: leakedIps.length ? `发现 ${leakedIps.join(", ")}` : "未泄露",
    status: leakedIps.length ? "abnormal" : "normal",
  });

  const timezones = remote.timezones || [];
  const timezoneMatch = timezones.includes(local.timezone);
  let timezoneValue = `${local.timezone || "unknown"} = ${countryName}`;
  let timezoneStatus = "normal";
  if (!timezones.length) {
    timezoneValue = `${local.timezone || "unknown"}（缺少 IP 时区数据）`;
    timezoneStatus = "unknown";
  } else if (!timezoneMatch) {
    timezoneValue = `${local.timezone || "unknown"} ∉ ${countryName}（IP: ${timezones.join(", ")}）`;
    timezoneStatus = "abnormal";
  }
  findings.push({
    dimension: "timezone_match",
    label: LABELS.timezone_match,
    value: timezoneValue,
    status: timezoneStatus,
  });

  const firstLanguage = (local.languages[0] || "").toLowerCase();
  const languageCode = firstLanguage.split("-")[0];
  const countryLanguageSet = new Set(
    (countryLanguages[remote.ip.country] || []).map((item) => item.toLowerCase()),
  );
  let languageValue = `${firstLanguage || "unknown"} ∉ ${countryName}常见语言`;
  let languageStatus = "normal";
  if (!countryLanguageSet.size) {
    languageValue = `${firstLanguage || "unknown"}（缺少国家语言数据）`;
    languageStatus = "unknown";
  } else if (
    !countryLanguageSet.has(firstLanguage) &&
    !countryLanguageSet.has(languageCode)
  ) {
    languageStatus = "abnormal";
  } else {
    languageValue = `${firstLanguage || "unknown"} ∈ ${countryName}常见语言`;
  }
  findings.push({
    dimension: "language_match",
    label: LABELS.language_match,
    value: languageValue,
    status: languageStatus,
  });

  return { findings, countryName };
}

function buildClaudeRows(remote, claudeEnv, browserGeo, countryName) {
  if (!claudeEnv) {
    return [
      {
        dimension: "claude_code",
        label: LABELS.claude_code,
        value: "本机配置检查不可用",
        status: "unknown",
      },
    ];
  }

  const settings = claudeEnv.settings || {};
  const proxy = settings.proxy || { configured: false };
  const claude = claudeEnv.claude || {};
  const terminal = claudeEnv.terminal || {};
  const system = claudeEnv.system || {};
  const rows = [];

  if (claude.found) {
    const login =
      claude.loggedIn === false
        ? "未登录"
        : claude.authMethod
          ? `${claude.authMethod} 已登录`
          : null;
    rows.push({
      dimension: "claude_code",
      label: LABELS.claude_code,
      value: [claude.version, login].filter(Boolean).join(" · "),
      status: claude.loggedIn === false ? "abnormal" : "normal",
    });
  } else {
    rows.push({
      dimension: "claude_code",
      label: LABELS.claude_code,
      value: "未检测到",
      status: "unknown",
    });
  }

  let apiEntry = "未确认";
  let apiEntryStatus = "unknown";
  if (settings.overriddenBaseUrl) {
    apiEntry = "检测到自定义 Base URL";
    apiEntryStatus = "warn";
  } else if (claude.apiProvider === "firstParty") {
    apiEntry = "官方 Claude（firstParty）";
    apiEntryStatus = "normal";
  } else if (claude.apiProvider) {
    apiEntry = claude.apiProvider;
    apiEntryStatus = "warn";
  }
  rows.push({
    dimension: "claude_api_entry",
    label: LABELS.claude_api_entry,
    value: apiEntry,
    status: apiEntryStatus,
  });

  if (!settings.found) {
    rows.push({
      dimension: "claude_proxy",
      label: LABELS.claude_proxy,
      value: "未找到 Claude Code 设置文件",
      status: "unknown",
    });
  } else if (!proxy.configured) {
    rows.push({
      dimension: "claude_proxy",
      label: LABELS.claude_proxy,
      value: "未设置（使用系统网络）",
      status: "unknown",
    });
  } else if (!proxy.valid) {
    rows.push({
      dimension: "claude_proxy",
      label: LABELS.claude_proxy,
      value: "代理地址格式无效",
      status: "abnormal",
    });
  } else {
    const address = `${proxy.host}:${proxy.port}`;
    if (!settings.httpHttpsConsistent) {
      rows.push({
        dimension: "claude_proxy",
        label: LABELS.claude_proxy,
        value: `${address} · HTTP / HTTPS 不一致`,
        status: "abnormal",
      });
    } else if (settings.proxyBypassedForAnthropic) {
      rows.push({
        dimension: "claude_proxy",
        label: LABELS.claude_proxy,
        value: `${address} · api.anthropic.com 被 NO_PROXY 绕过`,
        status: "abnormal",
      });
    } else {
      rows.push({
        dimension: "claude_proxy",
        label: LABELS.claude_proxy,
        value: `${address} · HTTP / HTTPS 一致`,
        status: "normal",
      });
    }
  }

  rows.push({
    dimension: "claude_tls",
    label: LABELS.claude_tls,
    value:
      settings.tlsVerify === false
        ? "已关闭（NODE_TLS_REJECT_UNAUTHORIZED=0）"
        : settings.tlsVerify === true
          ? "开启"
          : "默认开启",
    status: settings.tlsVerify === false ? "abnormal" : "normal",
  });

  if (claudeEnv.proxyEgress?.ok) {
    const same = claudeEnv.proxyEgress.ip === remote.ip.address;
    rows.push({
      dimension: "claude_proxy_egress",
      label: LABELS.claude_proxy_egress,
      value: same
        ? `${claudeEnv.proxyEgress.ip}（与终端一致）`
        : `${claudeEnv.proxyEgress.ip}（≠ 终端 ${remote.ip.address}）`,
      status: same ? "normal" : "abnormal",
    });
  } else if (proxy.configured) {
    rows.push({
      dimension: "claude_proxy_egress",
      label: LABELS.claude_proxy_egress,
      value: "探测失败",
      status: "abnormal",
    });
  } else {
    rows.push({
      dimension: "claude_proxy_egress",
      label: LABELS.claude_proxy_egress,
      value: "未配置代理",
      status: "unknown",
    });
  }

  if (browserGeo?.ipAddress) {
    const same = browserGeo.ipAddress === remote.ip.address;
    rows.push({
      dimension: "claude_browser_egress",
      label: LABELS.claude_browser_egress,
      value: same
        ? `${browserGeo.ipAddress}（与终端一致）`
        : `${browserGeo.ipAddress}（≠ 终端 ${remote.ip.address}）`,
      status: same ? "normal" : "abnormal",
    });
  } else {
    rows.push({
      dimension: "claude_browser_egress",
      label: LABELS.claude_browser_egress,
      value: "未能直接读取",
      status: "unknown",
    });
  }

  const terminalTimezone = terminal.timezone || "";
  if (terminalTimezone && remote.timezones?.length) {
    const same = remote.timezones.includes(terminalTimezone);
    rows.push({
      dimension: "claude_terminal_timezone",
      label: LABELS.claude_terminal_timezone,
      value: same
        ? `${terminalTimezone} = ${countryName}`
        : `${terminalTimezone} ∉ ${countryName}（IP: ${remote.timezones.join(", ")}）`,
      status: same ? "normal" : "abnormal",
    });
  } else {
    rows.push({
      dimension: "claude_terminal_timezone",
      label: LABELS.claude_terminal_timezone,
      value: terminalTimezone || "未知",
      status: "unknown",
    });
  }

  rows.push({
    dimension: "claude_terminal_locale",
    label: LABELS.claude_terminal_locale,
    value: terminal.locale || "未知",
    status: terminal.locale
      ? isZhCnLike(terminal.locale)
        ? "abnormal"
        : "normal"
      : "unknown",
  });

  if (system.locale) {
    const regionDiffers = Boolean(
      system.region && remote.ip.country && system.region !== remote.ip.country,
    );
    rows.push({
      dimension: "claude_system_locale",
      label: LABELS.claude_system_locale,
      value: `${system.locale}${system.languages?.length ? ` · ${system.languages.join(", ")}` : ""}${regionDiffers ? "（与出口国家不同）" : ""}`,
      status: regionDiffers ? "warn" : "normal",
    });
  } else {
    rows.push({
      dimension: "claude_system_locale",
      label: LABELS.claude_system_locale,
      value: "未读取到系统区域设置",
      status: "unknown",
    });
  }

  if (claudeEnv.apiProbe?.ok) {
    const code = claudeEnv.apiProbe.status;
    rows.push({
      dimension: "claude_api_probe",
      label: LABELS.claude_api_probe,
      value: `HTTP ${code}${claudeEnv.apiProbe.viaProxy ? " · 经配置代理" : " · 直连"}`,
      status: code === 403 || code >= 500 ? "warn" : "normal",
    });
  } else {
    rows.push({
      dimension: "claude_api_probe",
      label: LABELS.claude_api_probe,
      value: "不可达",
      status: "abnormal",
    });
  }

  return rows;
}

function buildClaudeAdvice(remote, claudeEnv, browserGeo, countryName) {
  const advice = [];
  if (!claudeEnv) {
    advice.push("无法读取 Claude Code 本机环境；请确认本地服务运行正常。");
    return advice;
  }

  const settings = claudeEnv.settings || {};
  const proxy = settings.proxy || { configured: false };
  const terminal = claudeEnv.terminal || {};
  const system = claudeEnv.system || {};

  if (!settings.found) {
    advice.push("未找到 ~/.claude/settings.json：没有可检查的 Claude Code 代理配置。");
  }
  if (proxy.configured && !proxy.valid) {
    advice.push("Claude Code 的代理地址无法解析，请检查 settings 中的 HTTP(S)_PROXY。");
  }
  if (settings.found && proxy.configured && !settings.httpHttpsConsistent) {
    advice.push("HTTP_PROXY 与 HTTPS_PROXY 不一致；Claude API 使用 HTTPS，应以 HTTPS_PROXY 的线路为准。");
  }
  if (settings.proxyBypassedForAnthropic) {
    advice.push("NO_PROXY 覆盖了 api.anthropic.com，Claude Code 请求不会走已配置的代理。");
  }
  if (settings.tlsVerify === false) {
    advice.push("NODE_TLS_REJECT_UNAUTHORIZED=0 已关闭证书校验，建议改回 1。");
  }
  if (settings.overriddenBaseUrl) {
    advice.push("检测到自定义 API Base URL；若使用官方 Claude Code，建议确认其来源并保持官方登录方式。");
  }
  if (claudeEnv.proxyEgress?.ok && claudeEnv.proxyEgress.ip !== remote.ip.address) {
    advice.push(
      `Claude Code 代理出口 ${claudeEnv.proxyEgress.ip} 与终端出口 ${remote.ip.address} 不同；检查 settings 代理和 Clash 分流。`,
    );
  }
  if (claudeEnv.proxyEgress?.ok === false) {
    advice.push("通过 Claude Code 配置的代理没有拿到出口 IP；先修复代理连通性。");
  }
  if (browserGeo?.ipAddress && browserGeo.ipAddress !== remote.ip.address) {
    advice.push(
      `浏览器出口 ${browserGeo.ipAddress} 与终端出口 ${remote.ip.address} 不同；浏览器设置或分流可能不同，不能把浏览器结果当作 CLI 出口。`,
    );
  }
  if (terminal.locale && isZhCnLike(terminal.locale)) {
    advice.push("终端 Node 的 Intl locale 是 zh-CN；检查终端 LANG / LC_ALL 是否设置成了中文区域。");
  }
  if (terminal.timezone && remote.timezones?.length && !remote.timezones.includes(terminal.timezone)) {
    advice.push(
      `终端时区 ${terminal.timezone} 与出口 IP 可用时区 ${remote.timezones.join(", ")} 不一致。`,
    );
  }
  if (system.region && remote.ip.country && system.region !== remote.ip.country) {
    advice.push(
      `macOS 地区/语言为 ${system.locale} / ${(system.languages || []).join(", ")}，与出口国家（${countryName}）不同。如愿意，可在「系统设置 → 通用 → 语言与地区」把地区改为 ${countryName}、首选语言设为英语（当地）后重启浏览器和终端再测；当前 Claude Code 的 Node/Intl locale 是 ${terminal.locale || "未知"}。`,
    );
  }
  if (!claudeEnv.apiProbe?.ok) {
    advice.push("经当前配置路径无法连接 api.anthropic.com；先排查代理或网络连通性。");
  } else if (claudeEnv.apiProbe.status === 403) {
    advice.push("Anthropic API 返回 HTTP 403，可能是网络策略或风控拦截；先检查出口 IP。");
  } else if (claudeEnv.apiProbe.status >= 500) {
    advice.push(`Anthropic API 返回 HTTP ${claudeEnv.apiProbe.status}，服务侧暂时异常，稍后再测。`);
  }
  if (terminal.timezoneOffsetMinutes === -480) {
    advice.push(
      "注意：原参考规则会把任何 UTC+8 都算作 15 分，但马来西亚、新加坡等也是 UTC+8；只要时区与出口一致，不必为清零改真实时区。",
    );
  }
  if (!advice.length) {
    advice.push("未发现明显的代理链路、时区或语言冲突；这只是本机信号，不代表 Anthropic 的官方风控结论。");
  }
  return advice;
}

function summarizeClaudeRows(rows) {
  const abnormal = rows.filter((row) => row.status === "abnormal").length;
  const warn = rows.filter((row) => row.status === "warn").length;
  if (abnormal > 0) {
    return {
      tone: "bad",
      text: `发现 ${abnormal} 项需处理${warn ? `，另有 ${warn} 项提示` : ""}。`,
    };
  }
  if (warn > 0) {
    return { tone: "warn", text: `有 ${warn} 项提示，未发现硬性冲突。` };
  }
  if (rows.some((row) => row.status === "unknown")) {
    return { tone: "neutral", text: "部分项目不可用。" };
  }
  return { tone: "good", text: "未发现明显的代理或本地设置冲突。" };
}

function estimateNetworkLevel(remote) {
  const network = remote.network || {};
  if (network.proxy === true || network.vpn === true) return "high";
  if (typeof network.riskScore === "number") {
    if (network.riskScore >= 70) return "high";
    if (network.riskScore >= 35) return "moderate";
    return "safe";
  }
  // 风控源不可用时给保守结论，配合下面的降级提示。
  return "moderate";
}

function higherLevel(a, b) {
  return LEVEL_RANK[a] >= LEVEL_RANK[b] ? a : b;
}

function formatPlainReport(report) {
  const lines = ["网络环境风险检测（本地版）"];
  lines.push(`整体结论：${report.bannerTitle}`);
  lines.push("");
  lines.push("IP 基础信息");
  for (const row of report.ipRows) lines.push(`${row.label}：${row.value}`);
  lines.push("");
  lines.push("网络与 IP");
  for (const row of report.networkRows) lines.push(`${row.label}：${row.value}`);
  lines.push("");
  lines.push("本地环境暴露");
  for (const row of report.localRows) lines.push(`${row.label}：${row.value}`);
  if (report.claudeRows?.length) {
    lines.push("");
    lines.push("Claude Code 本机环境");
    for (const row of report.claudeRows) lines.push(`${row.label}：${row.value}`);
  }
  if (report.claudeAdvice?.length) {
    lines.push("");
    lines.push("提示");
    for (const item of report.claudeAdvice) lines.push(`- ${item}`);
  }
  if (report.warnings?.length) {
    lines.push("");
    lines.push(`注意：${report.warnings.join("；")}`);
  }
  return lines.join("\n");
}

function renderSuccess(remote, local, webrtcIps, claudeEnv = null, browserGeo = null) {
  const { findings: networkFindings, countryName } = buildNetworkFindings(
    remote,
    local,
    webrtcIps,
  );
  const claudeRows = buildClaudeRows(remote, claudeEnv, browserGeo, countryName);
  const claudeAdvice = buildClaudeAdvice(remote, claudeEnv, browserGeo, countryName);
  const claudeSummary = summarizeClaudeRows(claudeRows);
  const networkLevel = estimateNetworkLevel(remote);
  const baseLevel = higherLevel(networkLevel, local.level);
  const claudeLevel = claudeRows.some((row) => row.status === "abnormal")
    ? "moderate"
    : "safe";
  const overallLevel = higherLevel(baseLevel, claudeLevel);
  const [bannerTitle] = BANNERS[overallLevel];
  let bannerSubtitle = BANNERS[overallLevel][1];
  if (
    baseLevel === "safe" &&
    (claudeSummary.tone === "bad" || claudeSummary.tone === "warn")
  ) {
    bannerSubtitle = `${claudeSummary.text}详见下方明细。`;
  }

  const ipRows = [
    { dimension: "ip_address", label: "IP 地址", value: remote.ip.address },
    {
      dimension: "location",
      label: "归属地",
      value: [countryName, remote.ip.region, remote.ip.city].filter(Boolean).join(" "),
    },
    {
      dimension: "asn",
      label: "ASN",
      value: remote.ip.asn
        ? `AS${remote.ip.asn}${remote.ip.operator ? ` ${remote.ip.operator}` : ""}`
        : "未知",
    },
  ];

  setBanner(overallLevel, bannerTitle, bannerSubtitle);
  dom.degraded.hidden = !(remote.warnings?.length > 0);
  dom.degraded.textContent = "部分检测项暂不可用，结果可能不完整";
  if (remote.warnings?.length) dom.degraded.title = remote.warnings.join("；");
  renderRows(dom.ipInfo, ipRows);
  renderRows(dom.network, networkFindings);
  renderRows(dom.local, local.findings);
  dom.localTip.hidden = !local.findings.some(
    (finding) => finding.status === "abnormal",
  );
  renderRows(dom.claude, claudeRows);
  dom.claudeAdvice.replaceChildren(
    ...claudeAdvice.map((text) => {
      const item = document.createElement("li");
      item.textContent = text;
      return item;
    }),
  );
  dom.claudeAdvice.hidden = claudeAdvice.length === 0;

  latestReport = {
    bannerTitle,
    ipRows,
    networkRows: networkFindings,
    localRows: local.findings,
    claudeRows,
    claudeAdvice,
    warnings: remote.warnings || [],
    raw: { network: remote, local, webrtcIps, claudeEnv, browserGeo },
  };
  dom.copy.disabled = false;
  dom.retry.disabled = false;
}

async function runCheck() {
  if (loading) return;
  loading = true;
  const id = ++runId;
  latestReport = null;
  showLoading();

  try {
    // 和参考检测页一样先并行收集浏览器信号；网络请求同时开始，缩短等待。
    const networkPromise = fetch("/api/network", { cache: "no-store" });
    const claudeEnvPromise = fetch("/api/claude-env", { cache: "no-store" })
      .then((response) => (response.ok ? response.json() : null))
      .catch(() => null);
    const browserGeoPromise = getBrowserGeo();
    const local = collectLocalExposure();
    const webrtcIps = await collectWebrtcIps();
    const response = await networkPromise;
    if (!response.ok) {
      let detail = `HTTP ${response.status}`;
      try {
        const body = await response.json();
        if (body.error) detail = body.error;
      } catch {
        // 保留 HTTP 状态。
      }
      throw new Error(detail);
    }
    const remote = await response.json();
    const claudeEnv = await claudeEnvPromise;
    const browserGeo = await browserGeoPromise;
    if (id !== runId) return;
    renderSuccess(remote, local, webrtcIps, claudeEnv, browserGeo);
  } catch (error) {
    if (id !== runId) return;
    console.error("检测失败", error);
    setBanner("loading", "检测失败", "网络检测请求失败，请稍后重新检测");
    dom.degraded.hidden = false;
    dom.degraded.textContent = error.message || "未知错误";
    dom.degraded.title = "";
    dom.localTip.hidden = true;
    dom.copy.disabled = true;
    dom.retry.disabled = false;
    dom.claudeAdvice.replaceChildren();
    dom.claudeAdvice.hidden = true;
    renderRows(dom.network, placeholderRows(NETWORK_ORDER, "不可用"));
    renderRows(dom.local, placeholderRows(LOCAL_ORDER, "不可用"));
    renderRows(dom.claude, placeholderRows(CLAUDE_ORDER, "不可用"));
  } finally {
    loading = false;
  }
}

dom.retry.addEventListener("click", () => {
  if (!loading) runCheck();
});

dom.copy.addEventListener("click", async () => {
  if (!latestReport) return;
  const original = dom.copy.textContent;
  try {
    await navigator.clipboard.writeText(formatPlainReport(latestReport));
    dom.copy.textContent = "已复制";
    setTimeout(() => {
      dom.copy.textContent = original;
    }, 1500);
  } catch (error) {
    console.error("复制失败", error);
    dom.copy.textContent = "复制失败";
    setTimeout(() => {
      dom.copy.textContent = original;
    }, 1500);
  }
});

runCheck();
