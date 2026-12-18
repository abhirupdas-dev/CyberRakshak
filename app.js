const API_BASE = window.location.hostname.includes("onrender.com")
  ? ""
  : "https://cyberrakshak-2a4k.onrender.com";

window.addEventListener("load", () => {
  const overlay = document.getElementById("welcomeOverlay");
  if (!overlay) return;
  const closeWelcome = () => overlay.classList.add("hide");
  setTimeout(closeWelcome, 3200);
  overlay.addEventListener("click", closeWelcome);
});

let scansCount = 0;
let threatsCount = 0;

// Official & trusted domain suffixes / hosts (reduces false positives)
const TRUSTED_SUFFIXES = [
  ".gov.in", ".nic.in", ".ac.in", ".edu.in", ".edu", ".gov"
];
const TRUSTED_HOSTS = [
  "sbi.co.in", "onlinesbi.sbi", "hdfcbank.com", "icicibank.com",
  "axisbank.com", "pnbindia.in", "bankofbaroda.in", "npci.org.in",
  "cesc.co.in", "wbsedcl.in", "wbsetcl.in", "makautwb.ac.in",
  "nsec.ac.in", "wikipedia.org", "google.com", "microsoft.com",
  "github.com", "cybercrime.gov.in", "sancharsaathi.gov.in"
];

function isTrustedDomain(hostname) {
  const h = (hostname || "").toLowerCase().replace(/^www\./, "");
  if (TRUSTED_SUFFIXES.some(s => h.endsWith(s))) return true;
  if (TRUSTED_HOSTS.some(d => h === d || h.endsWith("." + d))) return true;
  return false;
}

function updateResultUI(score, checks, adviceOverride) {
  score = Math.min(Math.max(Math.round(score), 0), 100);

  let color = "#22c55e";
  let verdict = "LIKELY SAFE";
  let advice = "No major red flags found. Still check the exact spelling before entering passwords or OTPs.";
  if (score >= 30 && score < 60) {
    color = "#f59e0b";
    verdict = "SUSPICIOUS";
    advice = "Proceed carefully. Confirm this link on the official website or app first.";
  } else if (score >= 60) {
    color = "#ef4444";
    verdict = "HIGH RISK THREAT";
    advice = "Avoid opening this link. If money was lost, call 1930 or report at cybercrime.gov.in.";
  }
  if (adviceOverride) advice = adviceOverride;

  document.getElementById("resultSection").classList.remove("hidden");
  document.getElementById("scoreNum").textContent = score;
  document.getElementById("scoreNum").style.color = color;
  document.getElementById("gaugeRing").style.background = `conic-gradient(${color} ${score * 3.6}deg, rgba(148,163,184,0.22) 0deg)`;

  const badge = document.getElementById("verdictBadge");
  badge.textContent = verdict;
  badge.style.color = color;
  badge.style.border = `1px solid ${color}`;
  badge.style.background = "rgba(2, 6, 23, 0.7)";
  document.getElementById("adviceText").textContent = advice;

  const list = document.getElementById("checkList");
  list.innerHTML = "";
  checks.forEach(c => {
    const cls = c.status === "pass" ? "tag-pass" : c.status === "warn" ? "tag-warn" : "tag-fail";
    const lbl = c.status === "pass" ? "PASS" : c.status === "warn" ? "WARN" : "RISK";
    const el = document.createElement("div");
    el.className = "check-item";
    el.innerHTML = `<div class="tag ${cls}">${lbl}</div><div class="check-body"><strong>${c.title}</strong><span>${c.desc}</span></div>`;
    list.appendChild(el);
  });
}

document.querySelectorAll(".feature-card").forEach(card => {
  card.addEventListener("click", () => {
    document.querySelectorAll(".feature-card").forEach(c => c.classList.remove("active"));
    document.querySelectorAll(".tab-panel").forEach(p => p.classList.remove("active"));
    card.classList.add("active");
    document.getElementById("tab-" + card.dataset.tab).classList.add("active");
  });
});

function logLine(msg) {
  const out = document.getElementById("consoleOutput");
  const time = new Date().toLocaleTimeString();
  out.textContent += `\n[${time}] ${msg}`;
  out.scrollTop = out.scrollHeight;
}

function runUrlScan(raw) {
  const trimmed = raw.trim();
  if (!trimmed) return;

  const consoleOut = document.getElementById("consoleOutput");
  const isInvalid = /<|>/.test(trimmed) || /\s/.test(trimmed.split("?")[0]) || !trimmed.includes(".");
  if (isInvalid) {
    consoleOut.textContent = "[ERROR] Invalid URL format. Please enter a real website link (e.g. https://example.com), not HTML code or plain text.";
    document.getElementById("resultSection").classList.add("hidden");
    return;
  }

  consoleOut.textContent = "[SYSTEM] Starting local URL inspection...";
  logLine("Target: " + trimmed);

  let normalized = /^https?:\/\//i.test(trimmed) ? trimmed : "http://" + trimmed;
  let parsed;
  try {
    parsed = new URL(normalized);
  } catch (e) {
    consoleOut.textContent = "[ERROR] Could not parse that URL. Check the link and try again.";
    document.getElementById("resultSection").classList.add("hidden");
    return;
  }

  const lower = normalized.toLowerCase();
  const host = parsed ? parsed.hostname.toLowerCase() : "";
  const checks = [];
  let score = 0;

  const trusted = isTrustedDomain(host);
  if (trusted) {
    checks.push({ status: "pass", title: "Official / Trusted Domain", desc: "Domain matches a known official (.gov.in/.ac.in) or verified organization list." });
  }

  if (lower.startsWith("https://")) {
    checks.push({ status: "pass", title: "HTTPS Encryption", desc: "Connection uses HTTPS. Still verify the exact domain name." });
  } else {
    score += 20;
    checks.push({ status: "fail", title: "Missing HTTPS", desc: "Uses plain HTTP instead of HTTPS. Data can be intercepted." });
  }

  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(host)) {
    score += 30;
    checks.push({ status: "fail", title: "Raw IPv4 Hostname", desc: "Uses a bare IP address (" + host + ") instead of a standard domain." });
  } else {
    checks.push({ status: "pass", title: "Valid Domain Format", desc: "Uses a named hostname rather than a raw IP address." });
  }

  if (lower.includes("@")) {
    score += 25;
    checks.push({ status: "fail", title: "@ Redirect Symbol", desc: "Text before '@' can hide the real destination website." });
  }

  const keywords = ["login", "verify", "kyc", "update", "bank", "secure", "account", "urgent", "free", "bonus", "claim", "otp", "upi", "password"];
  const foundWords = keywords.filter(k => lower.includes(k));
  if (foundWords.length >= 2 && !trusted) {
    score += 25;
    checks.push({ status: "fail", title: "Multiple Phishing Keywords", desc: "Found sensitive terms: " + foundWords.join(", ") + "." });
  } else if (foundWords.length === 1 && !trusted) {
    score += 10;
    checks.push({ status: "warn", title: "Sensitive Keyword Found", desc: "Contains '" + foundWords[0] + "'. Verify official domain ownership." });
  } else if (!trusted) {
    checks.push({ status: "pass", title: "Clean Keyword Profile", desc: "No common scam or urgency keywords detected." });
  }

  const shorteners = ["bit.ly", "tinyurl.com", "t.co", "rb.gy", "is.gd", "shorturl.at"];
  if (shorteners.includes(host)) {
    score += 20;
    checks.push({ status: "warn", title: "URL Shortener Detected", desc: "Shortened links hide the true destination address." });
  }

  const sqli = ["' or ", "\" or ", "--", "union select", "drop table", "1=1", "%27"];
  const foundSqli = sqli.filter(p => lower.includes(p));
  if (foundSqli.length > 0) {
    score += 25;
    checks.push({ status: "fail", title: "SQL Injection Pattern", desc: "Detected risky pattern (" + foundSqli.join(", ") + "). Fix with parameterized queries." });
  }

  const riskyTlds = [".xyz", ".top", ".click", ".zip", ".gq", ".tk", ".ml"];
  const badTld = riskyTlds.find(t => host.endsWith(t));
  if (badTld) {
    score += 15;
    checks.push({ status: "warn", title: "High-Abuse Domain (" + badTld + ")", desc: "This extension is commonly used for temporary scam sites." });
  }

  // Heuristic check for unverified piracy / cracked software / game download sites
  const riskyHostTerms = ["crack", "keygen", "nulled", "pirate", "modapk", "games", "repack", "warez", "free-download", "ankergames"];
  const foundRiskyHost = riskyHostTerms.filter(t => host.includes(t));
  if (foundRiskyHost.length > 0 && !trusted) {
    score += 35;
    checks.push({
      status: "warn",
      title: "High-Risk Software / Download Site",
      desc: "Domain matches unverified download/gaming keywords (" + foundRiskyHost.join(", ") + "). These sites often carry malware or fake download buttons."
    });
  }

  score = Math.min(score, 100);
  scansCount++;
  if (score >= 60) threatsCount++;

  document.getElementById("totalScans").textContent = scansCount;
  document.getElementById("totalThreats").textContent = threatsCount;
  logLine("Local inspection finished. Initial Risk Score: " + score + "/100");
  updateResultUI(score, checks);

  // External VirusTotal API check via Python backend (updates UI live)
  fetch(`${API_BASE}/api/scan-url`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url: trimmed })
  })
    .then(r => {
      if (r.status === 429) {
        logLine("Rate limit reached — please wait a minute before scanning again.");
        return null;
      }
      return r.json();
    })
    .then(data => {
      if (!data) return;
      if (data.virustotal && data.virustotal.used) {
        const mal = data.virustotal.malicious || 0;
        const sus = data.virustotal.suspicious || 0;
        const clean = data.virustotal.harmless || 0;
        logLine(`VirusTotal: ${mal} malicious, ${sus} suspicious, ${clean} clean.`);

        let vtScore = score;
        if (mal >= 3) {
          vtScore = Math.max(vtScore, 85);
          checks.unshift({ status: "fail", title: "VirusTotal Threat Alert", desc: `${mal} security engines flagged this URL as malicious (${sus} suspicious).` });
        } else if (mal >= 1 || sus >= 2) {
          vtScore = Math.max(vtScore, 60);
          checks.unshift({ status: "fail", title: "VirusTotal Flagged", desc: `${mal} malicious and ${sus} suspicious reports out of ${mal + sus + clean} engines.` });
        } else if (sus === 1) {
          vtScore = Math.max(vtScore, 35);
          checks.unshift({ status: "warn", title: "VirusTotal Caution", desc: `1 engine marked this URL suspicious (${clean} clean).` });
        } else {
          checks.unshift({ status: "pass", title: "VirusTotal Reputation", desc: `0 malicious, 0 suspicious across ${clean} engines.` });
        }

        if (score < 60 && vtScore >= 60) {
          threatsCount++;
          document.getElementById("totalThreats").textContent = threatsCount;
        }
        updateResultUI(vtScore, checks);
      } else if (data.virustotal) {
        logLine(`VirusTotal: ${data.virustotal.note}`);
      }
    })
    .catch(() => {
      logLine("Backend API offline — showing local browser results.");
    });
}

document.getElementById("scanBtn").addEventListener("click", () => runUrlScan(document.getElementById("urlInput").value));
document.getElementById("urlInput").addEventListener("keydown", e => {
  if (e.key === "Enter") runUrlScan(e.target.value);
});
document.querySelectorAll(".chip").forEach(chip => {
  chip.addEventListener("click", () => {
    document.getElementById("urlInput").value = chip.dataset.url;
    runUrlScan(chip.dataset.url);
  });
});

function checkPassword() {
  const pw = document.getElementById("pwInput").value;
  const out = document.getElementById("pwOutput");
  if (!pw) {
    out.innerHTML = `<div class="cidr-box"><small>STATUS</small><strong>Enter a password to analyze</strong></div>`;
    return;
  }

  let pool = 0;
  const hasLower = /[a-z]/.test(pw);
  const hasUpper = /[A-Z]/.test(pw);
  const hasNum = /[0-9]/.test(pw);
  const hasSym = /[^a-zA-Z0-9]/.test(pw);
  if (hasLower) pool += 26;
  if (hasUpper) pool += 26;
  if (hasNum) pool += 10;
  if (hasSym) pool += 32;

  const common = ["123456", "password", "qwerty", "admin", "welcome", "india", "abc123"];
  const isCommon = common.some(w => pw.toLowerCase().includes(w));

  let score = 0;
  if (pw.length >= 8) score += 25;
  if (pw.length >= 12) score += 25;
  if (hasLower && hasUpper) score += 15;
  if (hasNum) score += 15;
  if (hasSym) score += 20;
  if (isCommon) score = Math.max(score - 40, 5);
  score = Math.min(score, 100);

  let level = "WEAK";
  let color = "#ef4444";
  if (score >= 45 && score < 75) {
    level = "MEDIUM";
    color = "#f59e0b";
  } else if (score >= 75) {
    level = "STRONG";
    color = "#22c55e";
  }

  const entropy = Math.round(pw.length * Math.log2(Math.max(pool, 1)));
  let crackTime = "Instant (seconds)";
  if (entropy >= 75) crackTime = "Centuries";
  else if (entropy >= 60) crackTime = "Years";
  else if (entropy >= 45) crackTime = "Days to Months";
  else if (entropy >= 32) crackTime = "Minutes to Hours";

  const tip = isCommon
    ? "Avoid common dictionary words or sequences."
    : pw.length < 12
    ? "Use 12+ characters with symbols for better safety."
    : "Good mix of length and character variety.";

  out.innerHTML = `
    <div class="cidr-box"><small>STRENGTH</small><strong style="color:${color}">${level} (${score}/100)</strong></div>
    <div class="cidr-box"><small>LENGTH</small><strong>${pw.length} chars</strong></div>
    <div class="cidr-box"><small>EST. CRACK TIME</small><strong>${crackTime}</strong></div>
    <div class="cidr-box"><small>ENTROPY</small><strong>${entropy} bits</strong></div>
    <div class="cidr-box"><small>COMMON PATTERN</small><strong>${isCommon ? "YES (Risky)" : "No"}</strong></div>
    <div class="cidr-box"><small>RECOMMENDATION</small><strong>${tip}</strong></div>
  `;
}

document.getElementById("pwBtn").addEventListener("click", checkPassword);
document.getElementById("pwInput").addEventListener("input", checkPassword);
document.querySelectorAll(".pw-chip").forEach(btn => {
  btn.addEventListener("click", () => {
    document.getElementById("pwInput").value = btn.dataset.pw;
    checkPassword();
  });
});
checkPassword();

function analyzeMessage() {
  const msg = document.getElementById("msgInput").value.trim();
  const out = document.getElementById("msgOutput");
  if (!msg) {
    out.innerHTML = `<div class="cidr-box"><small>STATUS</small><strong>Paste a message to analyze</strong></div>`;
    return;
  }

  const lower = msg.toLowerCase();
  const words = msg.split(/\s+/).filter(Boolean);
  const urlMatches = msg.match(/(https?:\/\/[^\s]+|www\.[^\s]+|bit\.ly\/[^\s]+|tinyurl\.com\/[^\s]+|t\.co\/[^\s]+)/gi) || [];

  // Nuanced verdict for very short messages like "hi" / "hii" / "hello"
  if (words.length <= 2 && urlMatches.length === 0) {
    out.innerHTML = `
      <div class="cidr-box"><small>VERDICT</small><strong style="color:#f59e0b">INSUFFICIENT CONTEXT</strong></div>
      <div class="cidr-box"><small>TRIGGERS FOUND</small><strong>Short greeting / no link</strong></div>
      <div class="cidr-box"><small>ADVICE</small><strong>No scam link or keywords found, but unknown senders starting with "${msg}" can still be social-engineering attempts. Verify the sender before replying.</strong></div>
    `;
    fetch(`${API_BASE}/api/scan-message`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ message: msg, score: 0, verdict: "INSUFFICIENT CONTEXT" })
    }).catch(() => {});
    return;
  }

  const urgencyWords = ["urgent", "immediately", "tonight", "blocked", "suspended", "last warning", "overdue", "verify now"];
  const moneyWords = ["otp", "upi", "pin", "kyc", "lottery", "won", "refund", "claim", "reward", "free", "rs ", "₹"];

  const foundUrgency = urgencyWords.filter(w => lower.includes(w));
  const foundMoney = moneyWords.filter(w => lower.includes(w));

  let hasUntrustedLink = false;
  let hasTrustedLink = false;
  urlMatches.forEach(u => {
    try {
      const normalized = /^https?:\/\//i.test(u) ? u : "http://" + u;
      const h = new URL(normalized).hostname;
      if (isTrustedDomain(h)) hasTrustedLink = true;
      else hasUntrustedLink = true;
    } catch (e) {
      hasUntrustedLink = true;
    }
  });

  let score = 0;
  score += foundUrgency.length * 18;
  score += foundMoney.length * 18;

  const allFlags = [...foundUrgency, ...foundMoney];
  if (hasUntrustedLink) {
    score += 25;
    allFlags.push("unverified link");
  } else if (hasTrustedLink) {
    score = Math.max(0, score - 25);
    allFlags.push("official/trusted link");
  }
  score = Math.min(score, 100);

  let status = "LIKELY SAFE";
  let color = "#22c55e";
  let advice = hasTrustedLink
    ? "Message contains an official/trusted domain link. Still confirm on the official app before paying."
    : "No common scam triggers detected.";
  if (score >= 30 && score < 60) {
    status = "SUSPICIOUS";
    color = "#f59e0b";
    advice = "Verify directly with the sender or official app before taking action.";
  } else if (score >= 60) {
    status = "HIGH SCAM RISK";
    color = "#ef4444";
    advice = "Do NOT click links, share OTP, or send money. Report at cybercrime.gov.in or 1930.";
  }

  out.innerHTML = `
    <div class="cidr-box"><small>VERDICT</small><strong style="color:${color}">${status} (${score}/100)</strong></div>
    <div class="cidr-box"><small>TRIGGERS FOUND</small><strong>${allFlags.length ? allFlags.join(", ") : "None"}</strong></div>
    <div class="cidr-box"><small>ADVICE</small><strong>${advice}</strong></div>
  `;

  fetch(`${API_BASE}/api/scan-message`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ message: msg, score: score, verdict: status })
  }).catch(() => {});
}

document.getElementById("msgScanBtn").addEventListener("click", analyzeMessage);
document.querySelectorAll(".msg-chip").forEach(btn => {
  btn.addEventListener("click", () => {
    document.getElementById("msgInput").value = btn.dataset.msg;
    analyzeMessage();
  });
});

// Save scam reports to Python backend
document.getElementById("reportBtn").addEventListener("click", async () => {
  const type = document.getElementById("scamType").value;
  const target = document.getElementById("scamTarget").value.trim() || "Unspecified Target";
  const notes = document.getElementById("scamNotes").value.trim() || "No extra notes";
  const log = document.getElementById("reportLog");
  log.textContent = "Saving report to server...";

  try {
    const resp = await fetch(`${API_BASE}/api/report`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ scam_type: type, suspicious_target: target, description: notes })
    });
    if (resp.status === 429) {
      log.textContent = "Rate limit reached — please wait a minute before submitting again.";
      return;
    }
    const data = await resp.json();
    if (resp.ok) {
      log.textContent = `Saved on server! Ticket ID: ${data.ticket_id} (Total stored: ${data.total_reports})`;
      document.getElementById("scamTarget").value = "";
      document.getElementById("scamNotes").value = "";
    } else {
      log.textContent = "Could not save report. Check server status.";
    }
  } catch (e) {
    log.textContent = "Server unreachable. Please try again shortly.";
  }
});

// Optional Module 04: Safe Phone Number Format & Scam-Report Checker
const phoneBtn = document.getElementById("phoneCheckBtn");
if (phoneBtn) {
  phoneBtn.addEventListener("click", async () => {
    const phoneInput = document.getElementById("phoneInput");
    const out = document.getElementById("phoneOutput");
    const raw = phoneInput ? phoneInput.value.trim() : "";
    if (!raw) {
      if (out) out.innerHTML = `<div class="cidr-box"><small>STATUS</small><strong>Enter a phone number to check</strong></div>`;
      return;
    }

    if (out) out.innerHTML = `<div class="cidr-box"><small>STATUS</small><strong>Checking number...</strong></div>`;

    try {
      const resp = await fetch(`${API_BASE}/api/check-phone`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ phone: raw })
      });
      const data = await resp.json();
      if (!resp.ok) {
        out.innerHTML = `<div class="cidr-box"><small>ERROR</small><strong>${data.error || "Invalid number"}</strong></div>`;
        return;
      }

      const riskColor = data.reported_count > 0 ? "#ef4444" : "#22c55e";
      const reportStatus = data.reported_count > 0
        ? `REPORTED (${data.reported_count}x)`
        : "Not reported in CyberRakshak";
      const scamList = data.scam_types && data.scam_types.length
        ? data.scam_types.join(", ")
        : "None";

      out.innerHTML = `
        <div class="cidr-box"><small>FORMATTED</small><strong>${data.formatted}</strong></div>
        <div class="cidr-box"><small>VALID FORMAT</small><strong>${data.valid ? "Yes" : "No"}</strong></div>
        <div class="cidr-box"><small>REGION</small><strong>${data.region}</strong></div>
        <div class="cidr-box"><small>CARRIER</small><strong>${data.carrier}</strong></div>
        <div class="cidr-box"><small>SCAM REPORTS</small><strong style="color:${riskColor}">${reportStatus}</strong></div>
        <div class="cidr-box"><small>REPORTED TYPES</small><strong>${scamList}</strong></div>
      `;
    } catch (e) {
      if (out) out.innerHTML = `<div class="cidr-box"><small>ERROR</small><strong>Could not reach server.</strong></div>`;
    }
  });
}