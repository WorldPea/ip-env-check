import http from "node:http";
import { readFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import { spawn, execFile } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { randomUUID } from "node:crypto";
import os from "node:os";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);

const ROOT = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT || 0);
const NO_OPEN = process.argv.includes("--no-open") || process.env.NO_OPEN === "1";
const UA =
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 " +
  "(KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36";

const STATIC_FILES = {
  "/": ["index.html", "text/html; charset=utf-8"],
  "/index.html": ["index.html", "text/html; charset=utf-8"],
  "/app.js": ["app.js", "text/javascript; charset=utf-8"],
  "/style.css": ["style.css", "text/css; charset=utf-8"],
  "/country-languages.json": ["country-languages.json", "application/json; charset=utf-8"],
};

async function fetchJson(url, timeoutMs = 15_000) {
  const response = await fetch(url, {
    headers: { Accept: "application/json", "User-Agent": UA },
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!response.ok) {
    throw new Error(`HTTP ${response.status}`);
  }
  return response.json();
}

function asBoolean(value) {
  if (value === true || value === "yes" || value === "true") return true;
  if (value === false || value === "no" || value === "false") return false;
  return null;
}

function errorText(reason) {
  if (reason instanceof Error) {
    if (reason.name === "TimeoutError") return "请求超时";
    return reason.message;
  }
  return String(reason);
}

async function getGeo() {
  try {
    const geo = await fetchJson("https://freeipapi.com/api/json/");
    if (!geo.ipAddress) throw new Error("响应缺少 IP");
    return {
      ipAddress: geo.ipAddress,
      ipVersion: `IPv${geo.ipVersion}`,
      country: geo.countryCode,
      countryName: geo.countryName,
      region: geo.regionName,
      city: geo.cityName,
      asn: String(geo.asn ?? ""),
      asnOrganization: geo.asnOrganization,
      timezones: Array.isArray(geo.timeZones) ? geo.timeZones : [],
    };
  } catch (primaryError) {
    // freeipapi 不可用时，用 ipify + ipwho.is 取基础地理信息。
    const ipResponse = await fetchJson("https://api.ipify.org?format=json");
    const who = await fetchJson(`https://ipwho.is/${encodeURIComponent(ipResponse.ip)}`);
    if (!who.success || !who.ip) {
      throw new Error(`定位服务不可用：${errorText(primaryError)}`);
    }
    return {
      ipAddress: who.ip,
      ipVersion: who.type,
      country: who.country_code,
      countryName: who.country,
      region: who.region,
      city: who.city,
      asn: String(who.connection?.asn ?? ""),
      asnOrganization: who.connection?.org ?? who.connection?.isp ?? "",
      timezones: who.timezone?.id ? [who.timezone.id] : [],
    };
  }
}

async function lookupNetwork() {
  const warnings = [];
  const geo = await getGeo();
  const ip = geo.ipAddress;

  const [proxyResult, abuseResult] = await Promise.allSettled([
    fetchJson(
      `https://proxycheck.io/v2/${encodeURIComponent(ip)}?vpn=1&asn=1&risk=1`,
    ),
    fetchJson(`https://isc.sans.edu/api/ip/${encodeURIComponent(ip)}?json`, 8_000),
  ]);

  const network = {
    type: null,
    riskScore: null,
    proxy: null,
    vpn: null,
  };

  if (proxyResult.status === "fulfilled") {
    const body = proxyResult.value;
    const item = body?.[ip];
    if (body?.status === "ok" && item) {
      network.type = typeof item.type === "string" ? item.type : null;
      const risk = Number(item.risk);
      network.riskScore = Number.isFinite(risk) ? risk : null;
      network.proxy = asBoolean(item.proxy);
      network.vpn = asBoolean(item.vpn);
      if (item.timezone && !geo.timezones.length) geo.timezones = [item.timezone];
    } else {
      warnings.push(
        `proxycheck.io：${body?.message || body?.status || "没有返回结果"}`,
      );
    }
  } else {
    warnings.push(`proxycheck.io：${errorText(proxyResult.reason)}`);
  }

  let abuse = { available: false, count: null, attacks: null };
  if (abuseResult.status === "fulfilled") {
    const item = abuseResult.value?.ip;
    if (item) {
      abuse = {
        available: true,
        count: typeof item.count === "number" ? item.count : null,
        attacks: typeof item.attacks === "number" ? item.attacks : null,
      };
    } else {
      warnings.push("ISC SANS：没有返回结果");
    }
  } else {
    warnings.push(`ISC SANS：${errorText(abuseResult.reason)}`);
  }

  return {
    request_id: randomUUID(),
    checked_at: new Date().toISOString(),
    ip: {
      address: ip,
      version: geo.ipVersion,
      country: geo.country,
      country_name: geo.countryName,
      region: geo.region,
      city: geo.city,
      asn: geo.asn,
      operator: geo.asnOrganization,
    },
    timezones: geo.timezones,
    network,
    abuse,
    warnings,
    sources: [
      "freeipapi.com — IP / 归属地 / ASN / 时区",
      "proxycheck.io — IP 类型 / 代理 / 风险分",
      "isc.sans.edu — 滥用记录",
    ],
  };
}

async function commandText(command, args, timeoutMs = 5_000) {
  try {
    const { stdout } = await execFileAsync(command, args, {
      timeout: timeoutMs,
      maxBuffer: 1024 * 1024,
    });
    return String(stdout).trim();
  } catch {
    return null;
  }
}

function normalizeProxyUrl(raw) {
  if (!raw) return null;
  try {
    const parsed = new URL(raw.includes("://") ? raw : `http://${raw}`);
    const port = parsed.port || (parsed.protocol === "https:" ? "443" : "80");
    return `${parsed.protocol}//${parsed.hostname}:${port}`;
  } catch {
    return raw;
  }
}

function describeProxy(raw) {
  if (!raw) return { configured: false, valid: false };
  try {
    const parsed = new URL(raw.includes("://") ? raw : `http://${raw}`);
    return {
      configured: true,
      valid: true,
      scheme: parsed.protocol.replace(":", ""),
      host: parsed.hostname,
      port: Number(parsed.port || (parsed.protocol === "https:" ? 443 : 80)),
      hasAuth: Boolean(parsed.username || parsed.password),
    };
  } catch {
    return { configured: true, valid: false, scheme: null, host: null, port: null, hasAuth: false };
  }
}

function isBypassedByNoProxy(noProxy, hostname) {
  if (!noProxy) return false;
  return noProxy.split(",").some((entry) => {
    const pattern = entry.trim().toLowerCase();
    if (!pattern) return false;
    if (pattern === "*") return true;
    const host = pattern.startsWith(".") ? pattern.slice(1) : pattern;
    return hostname === host || hostname.endsWith(`.${host}`);
  });
}

async function readClaudeSettings() {
  const home = os.homedir();
  const paths = [
    path.join(home, ".claude", "settings.json"),
    path.join(home, ".claude", "settings.local.json"),
  ];
  const parts = await Promise.all(
    paths.map(async (file) => {
      try {
        const data = JSON.parse(await readFile(file, "utf8"));
        return { found: true, env: data?.env && typeof data.env === "object" ? data.env : {} };
      } catch {
        return { found: false, env: {} };
      }
    }),
  );

  return {
    found: parts.some((part) => part.found),
    env: Object.assign({}, ...parts.map((part) => part.env)),
  };
}

function envValue(env, names) {
  for (const name of names) {
    if (typeof env[name] === "string" && env[name].trim()) return env[name].trim();
  }
  return null;
}

async function runCurl(targetUrl, proxyUrl = null) {
  const args = [
    "-sS",
    "--connect-timeout",
    "5",
    "--max-time",
    "16",
    "--noproxy",
    "",
  ];
  if (proxyUrl) args.push("--proxy", proxyUrl);
  args.push("-w", "\n__HTTP_STATUS__%{http_code}", targetUrl);

  const { stdout } = await execFileAsync("curl", args, {
    timeout: 20_000,
    maxBuffer: 1024 * 1024,
  });
  const match = String(stdout).match(/\n__HTTP_STATUS__(\d{3})\s*$/);
  if (!match) throw new Error("curl 未返回状态码");
  return {
    status: Number(match[1]),
    body: String(stdout).slice(0, match.index),
  };
}

async function inspectClaudeEnvironment() {
  const settings = await readClaudeSettings();
  const env = settings.env;

  const httpsProxy = envValue(env, ["HTTPS_PROXY", "https_proxy"]);
  const httpProxy = envValue(env, ["HTTP_PROXY", "http_proxy"]);
  const allProxy = envValue(env, ["ALL_PROXY", "all_proxy"]);
  const rawProxy = httpsProxy || httpProxy || allProxy;
  const proxy = describeProxy(rawProxy);
  const proxyValues = [httpProxy, httpsProxy].filter(Boolean).map(normalizeProxyUrl);
  const httpHttpsConsistent =
    Boolean(httpProxy && httpsProxy) &&
    proxyValues.every((value) => value === proxyValues[0]);
  const noProxy = envValue(env, ["NO_PROXY", "no_proxy"]) || "";
  const proxyBypassedForAnthropic = isBypassedByNoProxy(noProxy, "api.anthropic.com");
  const tlsSetting = envValue(env, ["NODE_TLS_REJECT_UNAUTHORIZED"]);
  const overriddenBaseUrl = Boolean(
    envValue(env, ["ANTHROPIC_BASE_URL", "ANTHROPIC_API_URL"]),
  );

  let localeInfo = {};
  try {
    const resolved = Intl.DateTimeFormat().resolvedOptions();
    localeInfo = { locale: resolved.locale, timezone: resolved.timeZone };
  } catch {
    localeInfo = { locale: null, timezone: null };
  }

  const [osLocale, osLanguagesRaw] = await Promise.all([
    process.platform === "darwin"
      ? commandText("defaults", ["read", "-g", "AppleLocale"], 2_000)
      : Promise.resolve(null),
    process.platform === "darwin"
      ? commandText("defaults", ["read", "-g", "AppleLanguages"], 2_000)
      : Promise.resolve(null),
  ]);
  const osLanguages = osLanguagesRaw
    ? Array.from(osLanguagesRaw.matchAll(/"([^"]+)"/g), (match) => match[1])
    : [];
  const osRegion = osLocale && osLocale.includes("_") ? osLocale.split("_").pop() : null;

  let claudeCli = { found: false, version: null, loggedIn: null, authMethod: null, apiProvider: null };
  const [versionText, authText] = await Promise.all([
    commandText("claude", ["--version"], 5_000),
    commandText("claude", ["auth", "status", "--json"], 8_000),
  ]);
  if (versionText) {
    claudeCli.found = true;
    claudeCli.version = versionText.match(/\b\d+\.\d+\.\d+\b/)?.[0] || versionText;
  }
  if (authText) {
    try {
      const auth = JSON.parse(authText);
      claudeCli.found = true;
      claudeCli.loggedIn = Boolean(auth.loggedIn);
      claudeCli.authMethod = auth.authMethod || null;
      claudeCli.apiProvider = auth.apiProvider || null;
    } catch {
      // 忽略非 JSON 输出，不影响其他检测项。
    }
  }

  let proxyEgress = null;
  if (proxy.configured && proxy.valid) {
    try {
      const result = await runCurl("https://api.ipify.org?format=json", rawProxy);
      const data = JSON.parse(result.body);
      if (data?.ip) proxyEgress = { ok: true, ip: data.ip };
    } catch {
      proxyEgress = { ok: false };
    }
  }

  let apiProbe;
  try {
    const useProxy = proxy.configured && proxy.valid && !proxyBypassedForAnthropic;
    const result = await runCurl(
      "https://api.anthropic.com/v1/messages",
      useProxy ? rawProxy : null,
    );
    apiProbe = { ok: true, status: result.status, viaProxy: useProxy };
  } catch {
    apiProbe = { ok: false };
  }

  return {
    checked_at: new Date().toISOString(),
    platform: process.platform,
    settings: {
      found: settings.found,
      proxy,
      httpHttpsConsistent,
      proxyBypassedForAnthropic,
      tlsVerify:
        tlsSetting === null ? null : tlsSetting !== "0",
      overriddenBaseUrl,
    },
    claude: claudeCli,
    terminal: {
      locale: localeInfo.locale || null,
      timezone: localeInfo.timezone || null,
      timezoneOffsetMinutes: new Date().getTimezoneOffset(),
      lang: process.env.LANG || null,
      lcAll: process.env.LC_ALL || null,
    },
    system: {
      locale: osLocale || null,
      languages: osLanguages,
      region: osRegion,
    },
    proxyEgress,
    apiProbe,
  };
}

function sendJson(res, status, body) {
  const text = JSON.stringify(body);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(text),
    "Cache-Control": "no-store",
  });
  res.end(text);
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, "http://127.0.0.1");

    if (url.pathname === "/api/network") {
      if (req.method !== "GET") {
        sendJson(res, 405, { error: "只支持 GET" });
        return;
      }
      try {
        sendJson(res, 200, await lookupNetwork());
      } catch (error) {
        console.error("网络检测失败：", error);
        sendJson(res, 502, { error: `无法获取网络检测数据：${errorText(error)}` });
      }
      return;
    }

    if (url.pathname === "/api/claude-env") {
      if (req.method !== "GET") {
        sendJson(res, 405, { error: "只支持 GET" });
        return;
      }
      try {
        sendJson(res, 200, await inspectClaudeEnvironment());
      } catch {
        sendJson(res, 500, { error: "无法读取 Claude Code 本机环境" });
      }
      return;
    }

    if (url.pathname === "/favicon.ico") {
      res.writeHead(204);
      res.end();
      return;
    }

    const entry = STATIC_FILES[url.pathname];
    if (!entry || req.method !== "GET") {
      res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Not found");
      return;
    }
    const [filename, contentType] = entry;
    const body = await readFile(path.join(ROOT, filename));
    res.writeHead(200, {
      "Content-Type": contentType,
      "Content-Length": body.length,
      "Cache-Control": "no-store",
    });
    res.end(body);
  } catch (error) {
    console.error("请求处理失败：", error);
    if (!res.headersSent) sendJson(res, 500, { error: "本地服务内部错误" });
    else res.end();
  }
});

server.on("error", (error) => {
  console.error("本地服务启动失败：", error.message);
  process.exit(1);
});

server.listen(PORT, "127.0.0.1", () => {
  const url = `http://127.0.0.1:${server.address().port}/`;
  console.log(`\n本地 IP 环境检测已启动：${url}`);
  console.log("在打开的页面中会自动检测。关闭此终端窗口或按 Ctrl+C 可停止服务。\n");

  if (NO_OPEN) return;

  let command = "open";
  let args = [url];
  if (process.platform === "darwin" && existsSync("/Applications/Google Chrome.app")) {
    args = ["-a", "Google Chrome", url];
  } else if (process.platform === "win32") {
    command = process.env.ComSpec || "cmd.exe";
    args = ["/c", "start", "", url];
  }
  const child = spawn(command, args, { detached: true, stdio: "ignore" });
  child.on("error", () => console.error(`请手动打开：${url}`));
  child.unref();
});
