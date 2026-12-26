const MULTI_TLDS = new Set([
  "co.uk",
  "com.au",
  "co.nz",
  "com.br",
  "co.jp",
  "com.sg",
]);

const SUSPICIOUS_KEYWORDS = [
  "airdrop",
  "claim",
  "connect-wallet",
  "connectwallet",
  "free-mint",
  "freemint",
  "whitelist",
  "mint-now",
  "wallet-verify",
  "verify-wallet",
  "sync-wallet",
  "restore-wallet",
  "seed",
  "passphrase",
  "drainer",
  "double-your",
];

function levenshtein(a, b) {
  if (a === b) return 0;
  if (!a.length) return b.length;
  if (!b.length) return a.length;
  const rows = Array.from({ length: a.length + 1 }, (_, i) => {
    const row = new Array(b.length + 1);
    row[0] = i;
    return row;
  });
  for (let j = 0; j <= b.length; j += 1) rows[0][j] = j;
  for (let i = 1; i <= a.length; i += 1) {
    for (let j = 1; j <= b.length; j += 1) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      rows[i][j] = Math.min(
        rows[i - 1][j] + 1,
        rows[i][j - 1] + 1,
        rows[i - 1][j - 1] + cost
      );
    }
  }
  return rows[a.length][b.length];
}

function registrableDomain(host) {
  const labels = host.split(".").filter(Boolean);
  if (labels.length < 2) return host;
  const lastTwo = labels.slice(-2).join(".");
  const lastThree = labels.slice(-3).join(".");
  if (MULTI_TLDS.has(lastTwo) && labels.length >= 3) return lastThree;
  return lastTwo;
}

function sld(host) {
  const base = registrableDomain(host);
  return base.split(".")[0] || host;
}

function hasHomograph(host) {
  return /[^\u0000-\u007f]/.test(host) || host.includes("xn--");
}

function looksLikeIp(host) {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(host);
}

function parseTarget(raw) {
  const trimmed = String(raw || "").trim();
  if (!trimmed) throw new Error("Enter a website or dApp URL.");

  let candidate = trimmed;
  if (candidate.startsWith("javascript:") || candidate.startsWith("data:")) {
    return {
      input: trimmed,
      protocol: candidate.split(":")[0],
      host: "",
      hostname: "",
      pathname: "",
      href: candidate,
      tricks: [candidate.split(":")[0]],
    };
  }

  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(candidate)) {
    candidate = `https://${candidate}`;
  }

  const url = new URL(candidate);
  const tricks = [];
  if (url.username || url.password) tricks.push("userinfo");
  if (looksLikeIp(url.hostname)) tricks.push("ip-host");
  if (url.protocol !== "https:" && url.protocol !== "http:") tricks.push("odd-protocol");

  return {
    input: trimmed,
    protocol: url.protocol.replace(":", ""),
    host: url.host,
    hostname: url.hostname.toLowerCase().replace(/\.$/, ""),
    pathname: url.pathname || "/",
    href: url.href,
    tricks,
  };
}

function hostChain(host) {
  const labels = host.split(".").filter(Boolean);
  const chain = [];
  for (let i = 0; i < labels.length - 1; i += 1) {
    chain.push(labels.slice(i).join("."));
  }
  return chain;
}

function keywordHits(target) {
  const hay = `${target.hostname}${target.pathname}`.toLowerCase();
  return SUSPICIOUS_KEYWORDS.filter((word) => hay.includes(word));
}

function brandImpersonation(host, brands) {
  const findings = [];
  const base = registrableDomain(host);
  const name = sld(host);
  const labels = host.split(".");

  for (const brand of brands) {
    const official = new Set(brand.domains.map((d) => d.toLowerCase()));
    if (official.has(host) || [...official].some((d) => host === d || host.endsWith(`.${d}`))) {
      continue;
    }

    for (const domain of official) {
      const brandSld = sld(domain);
      const distance = levenshtein(name, brandSld);
      if (name === brandSld || (name.length >= 4 && distance > 0 && distance <= 2)) {
        findings.push({
          level: "danger",
          code: "typosquat",
          message: `Looks like a typosquat of ${brand.name} (${domain}), but the real site is not ${base}.`,
        });
      } else if (brandSld.length >= 5 && name.includes(brandSld) && name !== brandSld) {
        findings.push({
          level: "danger",
          code: "brand-in-sld",
          message: `The domain name contains “${brandSld}” but is not the official ${brand.name} site (${domain}).`,
        });
      }

      if (labels.includes(brandSld) && base !== domain && !host.endsWith(`.${domain}`)) {
        findings.push({
          level: "danger",
          code: "brand-subdomain",
          message: `Uses “${brandSld}” in the hostname, but the registrable domain is ${base}, not official ${brand.name} (${brand.domains[0]}).`,
        });
        break;
      }
    }
  }

  return findings;
}

function blocklistHits(host, lists) {
  const findings = [];
  const chain = hostChain(host);
  for (const item of chain) {
    if (lists.blacklist.has(item)) {
      findings.push({
        level: "danger",
        code: "blocklist",
        message: `${item} is on the MetaMask eth-phishing-detect blocklist.`,
      });
    }
    if (lists.extra.has(item)) {
      findings.push({
        level: "danger",
        code: "local-blocklist",
        message: `${item} is on your local extra blocklist.`,
      });
    }
  }
  return findings;
}

function fuzzylistHits(host, fuzzylist) {
  const name = sld(host);
  const findings = [];
  for (const fuzzy of fuzzylist) {
    const fuzzyHost = String(fuzzy).toLowerCase();
    const fuzzySld = sld(fuzzyHost);
    if (!fuzzySld || fuzzySld.length < 4) continue;
    const distance = levenshtein(name, fuzzySld);
    if (distance > 0 && distance <= 2 && registrableDomain(host) !== registrableDomain(fuzzyHost)) {
      findings.push({
        level: "danger",
        code: "fuzzylist",
        message: `Hostname is close to known brand “${fuzzyHost}” from the MetaMask fuzzylist.`,
      });
      break;
    }
  }
  return findings;
}

export function analyzeUrl(raw, context) {
  const findings = [];
  let target;
  try {
    target = parseTarget(raw);
  } catch (err) {
    return {
      verdict: "error",
      title: "Could not check this input",
      summary: err.message,
      target: null,
      findings: [],
    };
  }

  if (target.tricks.includes("javascript") || target.protocol === "javascript") {
    findings.push({
      level: "danger",
      code: "javascript-url",
      message: "This is a javascript: link, not a normal website. Do not open it from a wallet prompt.",
    });
  }
  if (target.protocol === "data") {
    findings.push({
      level: "danger",
      code: "data-url",
      message: "This is a data: URL. Phishing pages sometimes hide this way.",
    });
  }
  if (target.tricks.includes("userinfo")) {
    findings.push({
      level: "danger",
      code: "userinfo",
      message: "The URL contains a username/password section. That is a common trick to disguise the real host.",
    });
  }
  if (target.tricks.includes("ip-host")) {
    findings.push({
      level: "suspicious",
      code: "ip-host",
      message: "The site is an IP address instead of a domain name. Legitimate dApps almost never do this.",
    });
  }
  if (target.hostname && hasHomograph(target.hostname)) {
    findings.push({
      level: "danger",
      code: "homograph",
      message: "The domain uses international/punycode characters, which can impersonate a familiar brand.",
    });
  }

  if (target.hostname) {
    findings.push(...blocklistHits(target.hostname, context.lists));
    findings.push(...brandImpersonation(target.hostname, context.brands));
    if (context.lists.fuzzylist.length) {
      findings.push(...fuzzylistHits(target.hostname, context.lists.fuzzylist));
    }
    const words = keywordHits(target);
    if (words.length) {
      findings.push({
        level: "suspicious",
        code: "keywords",
        message: `The URL uses common lure wording: ${words.join(", ")}.`,
      });
    }
  }

  const unique = [];
  const seen = new Set();
  for (const finding of findings) {
    const key = `${finding.code}:${finding.message}`;
    if (seen.has(key)) continue;
    seen.add(key);
    unique.push(finding);
  }

  const hasDanger = unique.some((f) => f.level === "danger");
  const hasSuspicious = unique.some((f) => f.level === "suspicious");

  if (hasDanger) {
    return {
      verdict: "danger",
      title: "Do not connect a wallet",
      summary:
        "This looks like a malicious or impersonating site. Connecting or signing can let a drainer empty the wallet.",
      target,
      findings: unique,
    };
  }
  if (hasSuspicious) {
    return {
      verdict: "suspicious",
      title: "Treat this as unsafe until proven otherwise",
      summary:
        "No exact blocklist hit, but the URL has warning signs. Do not connect until you independently confirm the official domain.",
      target,
      findings: unique,
    };
  }
  return {
    verdict: "unknown",
    title: "No match — that is not a green light",
    summary:
      "This URL is not on the loaded blocklists and did not trip impersonation checks. New drainers appear constantly. Only use official bookmarks.",
    target,
    findings: unique,
  };
}

export async function loadContext() {
  const [brandsFile, extraFile, mm] = await Promise.all([
    fetch("./data/brands.json").then((r) => r.json()),
    fetch("./data/extra-blocklist.json").then((r) => r.json()),
    loadMetamaskList(),
  ]);

  return {
    brands: brandsFile.brands || [],
    lists: {
      blacklist: new Set((mm.blacklist || []).map((h) => String(h).toLowerCase())),
      fuzzylist: mm.fuzzylist || [],
      extra: new Set((extraFile.hosts || []).map((h) => String(h).toLowerCase())),
    },
    source: mm.source,
    fetchedAt: mm.fetchedAt,
    count: (mm.blacklist || []).length,
  };
}

async function loadMetamaskList() {
  const url =
    "https://raw.githubusercontent.com/MetaMask/eth-phishing-detect/master/src/config.json";
  try {
    const response = await fetch(url, { cache: "no-cache" });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const data = await response.json();
    const snapshot = {
      blacklist: data.blacklist || data.blocklist || [],
      fuzzylist: data.fuzzylist || [],
      source: "MetaMask eth-phishing-detect",
      fetchedAt: new Date().toISOString(),
    };
    try {
      localStorage.setItem("drainer-guard-mm", JSON.stringify(snapshot));
    } catch {
      // Storage full or blocked: still use the list just downloaded.
    }
    return snapshot;
  } catch (err) {
    const cached = localStorage.getItem("drainer-guard-mm");
    if (cached) {
      const parsed = JSON.parse(cached);
      parsed.source = `${parsed.source} (cached; live fetch failed)`;
      return parsed;
    }
    return {
      blacklist: [],
      fuzzylist: [],
      source: "offline — MetaMask list could not be downloaded",
      fetchedAt: null,
    };
  }
}
