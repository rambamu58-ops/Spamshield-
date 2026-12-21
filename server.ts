import "dotenv/config";
import express from "express";
import path from "path";
import { fileURLToPath } from "url";
import { GoogleGenAI } from "@google/genai";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = Number(process.env.PORT || 3000);

app.use(express.json({ limit: "64kb" }));

const ai = new GoogleGenAI({
  apiKey: process.env.GEMINI_API_KEY,
  httpOptions: { headers: { "User-Agent": "aistudio-build" } },
});

interface WebSource {
  title: string;
  url: string;
}

const MESSAGE_ANALYSIS_SCHEMA = {
  type: "object",
  properties: {
    verdict: {
      type: "string",
      enum: ["safe", "spam", "phishing"],
      description: "Overall classification: safe (0-24), spam (25-59), or phishing (60-100).",
    },
    riskScore: {
      type: "integer",
      description: "Risk score from 0 (completely safe) to 100 (critical phishing threat).",
    },
    scamCategory: {
      type: "string",
      description:
        "Short plain-English category, e.g. 'Bank KYC Phishing', 'APK Malware Trap', 'Electricity Bill Threat', 'Part-Time Job Scam', 'Digital Arrest Scam', 'Promotional Spam', or 'Legitimate Alert'.",
    },
    summary: {
      type: "string",
      description: "Clear 2-sentence explanation in plain English tailored to an Indian smartphone user.",
    },
    hinglishSummary: {
      type: "string",
      description: "Short, easy-to-read 2-sentence explanation in simple Hinglish for families.",
    },
    researchSummary: {
      type: "string",
      description:
        "Concise 1-2 sentence summary of what web verification found (official domain match, known scam campaign, sender reports, or PIB/cybercrime warnings). Honestly state if no matching web reports were found.",
    },
    redFlags: {
      type: "array",
      items: {
        type: "object",
        properties: {
          title: { type: "string", description: "Short label for the red flag." },
          evidence: { type: "string", description: "Exact quoted snippet or pattern from the message." },
          reason: { type: "string", description: "Why this indicator signals risk." },
          severity: { type: "string", enum: ["low", "medium", "high"] },
        },
        required: ["title", "evidence", "reason", "severity"],
      },
      description: "Specific red flags detected (empty array if message is genuinely safe).",
    },
    advice: {
      type: "array",
      items: { type: "string" },
      description: "3 to 5 clear, practical action steps the user should take right now.",
    },
    reportChannels: {
      type: "array",
      items: {
        type: "object",
        properties: {
          label: { type: "string" },
          value: { type: "string" },
          purpose: { type: "string" },
        },
        required: ["label", "value", "purpose"],
      },
      description:
        "Relevant official Indian reporting channels (e.g., 1930, cybercrime.gov.in, Chakshu / sancharsaathi.gov.in, 1909 DND).",
    },
    whatsappWarning: {
      type: "string",
      description:
        "A concise warning message ready to forward to a family WhatsApp group (or safe confirmation note).",
    },
  },
  required: [
    "verdict",
    "riskScore",
    "scamCategory",
    "summary",
    "hinglishSummary",
    "researchSummary",
    "redFlags",
    "advice",
    "reportChannels",
    "whatsappWarning",
  ],
};

const LINK_ANALYSIS_SCHEMA = {
  type: "object",
  properties: {
    verdict: { type: "string", enum: ["safe", "spam", "phishing"] },
    riskScore: { type: "integer" },
    summary: { type: "string" },
    hinglishSummary: { type: "string" },
    impersonationTarget: { type: "string" },
    researchSummary: { type: "string" },
    advice: {
      type: "array",
      items: { type: "string" },
    },
  },
  required: [
    "verdict",
    "riskScore",
    "summary",
    "hinglishSummary",
    "impersonationTarget",
    "researchSummary",
    "advice",
  ],
};

function sanitizeText(val: unknown, maxLen: number): string {
  if (typeof val !== "string") return "";
  return val.trim().slice(0, maxLen);
}

function isSafeHttpUrl(raw: string): boolean {
  try {
    const parsed = new URL(raw);
    return parsed.protocol === "https:" || parsed.protocol === "http:";
  } catch {
    return false;
  }
}

function extractGroundedSources(interaction: {
  steps?: Array<{
    type?: string;
    content?: Array<{
      type?: string;
      annotations?: Array<{ type?: string; url?: string; title?: string }>;
    }>;
  }>;
}): WebSource[] {
  const byUrl = new Map<string, WebSource>();
  for (const step of interaction.steps ?? []) {
    if (step.type === "model_output") {
      for (const block of step.content ?? []) {
        if (block.type === "text") {
          for (const ann of block.annotations ?? []) {
            if (ann.type === "url_citation" && ann.url && isSafeHttpUrl(ann.url)) {
              if (!byUrl.has(ann.url)) {
                let fallbackTitle = ann.url;
                try {
                  fallbackTitle = new URL(ann.url).hostname.replace(/^www\./, "");
                } catch {
                  // keep raw url
                }
                byUrl.set(ann.url, {
                  url: ann.url,
                  title: (ann.title || fallbackTitle).trim().slice(0, 90),
                });
              }
            }
          }
        }
      }
    }
  }
  return Array.from(byUrl.values()).slice(0, 6);
}

async function runLiveWebResearch(
  researchPrompt: string
): Promise<{ findings: string; sources: WebSource[]; researchUsed: boolean }> {
  try {
    const interaction = await ai.interactions.create({
      model: "gemini-helium",
      store: false,
      system_instruction:
        "You are a threat-intelligence researcher verifying suspicious SMS, WhatsApp, email messages, phone numbers, sender IDs, and domains targeting users in India. Use Google Search to check: (1) whether the domain or sender matches the real official Indian brand/government portal, (2) whether this exact scam script, scheme, phone number, APK, or domain is reported by PIB Fact Check, cybercrime.gov.in, Sanchar Saathi, banks, or credible news, and (3) what the genuine official domain/channel is. Never tell users to visit suspicious sites. Return concise, factual bullet findings only.",
      input: researchPrompt,
      tools: [{ type: "google_search" }],
      generation_config: { thinking_level: "low" },
    });

    const findings = interaction.output_text?.trim() || "";
    const sources = extractGroundedSources(interaction);
    return {
      findings,
      sources,
      researchUsed: findings.length > 0 || sources.length > 0,
    };
  } catch (err) {
    console.warn("Live web research step skipped:", err);
    return { findings: "", sources: [], researchUsed: false };
  }
}

app.post("/api/scan-message", async (req, res) => {
  try {
    const channel = sanitizeText(req.body?.channel, 20) || "SMS";
    const sender = sanitizeText(req.body?.sender, 120);
    const message = sanitizeText(req.body?.message, 4000);
    const linkReport = Array.isArray(req.body?.linkReport) ? req.body.linkReport.slice(0, 10) : [];

    if (!message || message.length < 4) {
      res.status(400).json({ error: "Please paste a message with at least 4 characters to scan." });
      return;
    }

    if (!process.env.GEMINI_API_KEY) {
      res.status(503).json({
        error: "Gemini API key is not configured on the server. Please check Settings > Secrets.",
      });
      return;
    }

    // Stage 1: Real-time Google Search research on sender, brand, URLs, and scam script
    const researchPrompt = [
      `Investigate whether this ${channel} message in India is legitimate, spam, or phishing:`,
      sender ? `Sender header/number: ${sender}` : "Sender header/number: Not provided",
      `Message: "${message.slice(0, 1200)}"`,
      linkReport.length > 0
        ? `Extracted domains/URLs: ${linkReport.map((u: { hostname?: string; url?: string }) => u.hostname || u.url).filter(Boolean).join(", ")}`
        : "Extracted URLs: None",
      "Check official brand/government website domains in India, known scam reports, PIB Fact Check advisories, SMS sender ID rules (TRAI DLT headers), or reported numbers/domains.",
    ].join("\n");

    const research = await runLiveWebResearch(researchPrompt);

    // Stage 2: Structured security synthesis grounded in Stage 1 web research
    const synthesisPrompt = [
      `Analyze the following ${channel} message received by a smartphone user in India.`,
      sender ? `Sender header / number: ${sender}` : "Sender header / number: Not provided",
      `Message body:\n"""\n${message}\n"""`,
      linkReport.length > 0
        ? `Pre-extracted URL forensics:\n${JSON.stringify(linkReport)}`
        : "Pre-extracted URL forensics: No URLs detected in text.",
      research.researchUsed
        ? `Live Google Search Research Findings:\n${research.findings}`
        : "Live Google Search Research Findings: Unavailable for this scan; evaluate strictly from the message content and URL forensics.",
    ].join("\n\n");

    const interaction = await ai.interactions.create({
      model: "gemini-helium",
      store: false,
      system_instruction:
        "You are SpamShield AI, an accurate threat-intelligence analyst specializing in scams in India (English, Hinglish, and Hindi transliterated messages). " +
        "Cover ALL modern Indian scams: UPI collect/PIN traps, SBI/HDFC/ICICI/Axis/Kotak/PNB/Paytm/PhonePe KYC & PAN/Aadhaar expiry, electricity/gas/water disconnection threats, India Post/courier customs fees, FASTag recharge traps, RTO e-challan APK, wedding invitation APK, PM Kisan / fake govt yojana APK, credit card reward point expiry, Digital Arrest / CBI / police / FedEx impersonation, Telegram/WhatsApp part-time task scams, fake share market/IPO/crypto WhatsApp groups, OLX/QR code receive-money traps, fake ITR refunds, KBC/lottery, TRAI SIM block scams, loan-app extortion, and sextortion. " +
        "Understand Hinglish/Hindi urgency phrases such as 'band ho jayega', 'abhi update karo', 'link par click karo', 'chalan bharo', 'free recharge', 'paisa double', 'ghar baithe kamaye'. " +
        "Be accurate and balanced: classify as 'safe' (0-24) for genuinely benign personal chats, legitimate service/bank OTP alerts that warn NOT to share OTP and use verified official domains, or harmless messages; 'spam' (25-59) for promotional/marketing blasts, unsolicited loan offers, or suspicious cold messages without clear theft/malware; 'phishing' (60-100) for impersonation, urgent threats, credential/OTP/UPI harvesting, suspicious domains/shorteners/IPs, or APK downloads. " +
        "Cross-check the Live Google Search Research Findings carefully—if the domain or sender contradicts the official entity or matches known scam reports, raise the risk score accordingly. Never invent sources that are not in the research findings, and never advise clicking suspicious links. For spam/phishing, cite relevant official Indian channels (1930 Cyber Crime Helpline, cybercrime.gov.in, Chakshu / sancharsaathi.gov.in, or 1909 TRAI DND).",
      input: synthesisPrompt,
      generation_config: { thinking_level: "medium" },
      response_format: {
        type: "text",
        mime_type: "application/json",
        schema: MESSAGE_ANALYSIS_SCHEMA,
      },
    });

    const raw = interaction.output_text?.trim();
    if (!raw) {
      res.status(502).json({ error: "Received an empty analysis from the AI engine. Please try again." });
      return;
    }

    const parsed = JSON.parse(raw);
    const clampedScore = Math.max(0, Math.min(100, Number(parsed.riskScore) || 0));
    res.json({
      ...parsed,
      riskScore: clampedScore,
      verdict: ["safe", "spam", "phishing"].includes(parsed.verdict) ? parsed.verdict : "spam",
      researchUsed: research.researchUsed,
      sources: research.sources,
    });
  } catch (err: unknown) {
    const status = (err as { status?: number })?.status;
    console.error("Error in /api/scan-message:", err);
    if (status === 400 || status === 403) {
      res.status(status).json({
        error: "Unable to authenticate with the Gemini API. Please check your key in Settings > Secrets.",
      });
      return;
    }
    if (status === 429) {
      res.status(429).json({
        error: "Rate limit reached. Please wait a moment and try scanning again.",
      });
      return;
    }
    res.status(500).json({
      error: "Failed to complete message analysis. Please try again.",
    });
  }
});

app.post("/api/check-link", async (req, res) => {
  try {
    const urlText = sanitizeText(req.body?.url, 1500);
    const staticFindings = req.body?.staticFindings ?? {};

    if (!urlText || urlText.length < 3) {
      res.status(400).json({ error: "Please enter a URL or message containing links to inspect." });
      return;
    }

    if (!process.env.GEMINI_API_KEY) {
      res.status(503).json({
        error: "Gemini API key is not configured on the server. Please check Settings > Secrets.",
      });
      return;
    }

    // Stage 1: Live Google Search check on domain reputation & official brand website
    const research = await runLiveWebResearch(
      `Investigate the domain/URL reputation for: "${urlText.slice(0, 400)}". Static checks: ${JSON.stringify(staticFindings).slice(0, 600)}. Search whether the domain is officially owned by a legitimate Indian bank/government/company, or reported as phishing/spam/scam. Do NOT visit the URL directly.`
    );

    const interaction = await ai.interactions.create({
      model: "gemini-helium",
      store: false,
      system_instruction:
        "You are SpamShield AI's link safety specialist for India. Combine static URL forensics and the Live Google Search Research Findings (never attempt to visit suspicious URLs). Identify brand impersonation, verify whether the hostname matches the official Indian organization, explain clearly in English and simple Hinglish, summarize what web verification found in 'researchSummary', and provide safe next steps. Return 'safe' (0-24), 'spam' (25-59), or 'phishing' (60-100).",
      input: `Inspect this link input: "${urlText}"\n\nStatic heuristic analysis:\n${JSON.stringify(staticFindings)}\n\nLive Google Search Research Findings:\n${research.researchUsed ? research.findings : "Unavailable; rely on static analysis."}`,
      generation_config: { thinking_level: "low" },
      response_format: {
        type: "text",
        mime_type: "application/json",
        schema: LINK_ANALYSIS_SCHEMA,
      },
    });

    const raw = interaction.output_text?.trim();
    if (!raw) {
      res.status(502).json({ error: "Received an empty link analysis. Please try again." });
      return;
    }

    const parsed = JSON.parse(raw);
    const clampedScore = Math.max(0, Math.min(100, Number(parsed.riskScore) || 0));
    res.json({
      ...parsed,
      riskScore: clampedScore,
      verdict: ["safe", "spam", "phishing"].includes(parsed.verdict) ? parsed.verdict : "spam",
      researchUsed: research.researchUsed,
      sources: research.sources,
    });
  } catch (err: unknown) {
    console.error("Error in /api/check-link:", err);
    res.status(500).json({ error: "Unable to complete AI link check. Showing local risk analysis." });
  }
});

app.get("/privacy", (_req, res) => {
  res.setHeader("Content-Type", "text/html; charset=utf-8");
  res.send(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>Privacy Policy — SpamShield AI</title>
  <style>
    body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;max-width:760px;margin:0 auto;padding:32px 20px;line-height:1.65;color:#111827;background:#f9fafb}
    .card{background:#fff;border:1px solid #e5e7eb;border-radius:16px;padding:28px;box-shadow:0 1px 3px rgba(0,0,0,.05)}
    h1{margin:0 0 6px;font-size:1.75rem;color:#0f172a}
    h2{margin:24px 0 8px;font-size:1.15rem;color:#0f172a}
    p,li{color:#374151;font-size:.97rem}
    .meta{color:#6b7280;font-size:.875rem;margin-bottom:20px}
    a{color:#059669}
  </style>
</head>
<body>
  <main class="card">
    <h1>SpamShield AI — Privacy Policy</h1>
    <p class="meta">Effective Date: December 20, 2026</p>
    <p>SpamShield AI is designed as a privacy-first spam and phishing assistant. We do <strong>not</strong> sell your data, show third-party ads, or upload your contacts.</p>

    <h2>1. Information Accessed</h2>
    <ul>
      <li><strong>Android Notification Access (optional, user-enabled):</strong> Reads incoming notification sender names and message text from installed messaging apps (such as WhatsApp, SMS/RCS, Instagram, Telegram, Messenger, Snapchat, Email, LinkedIn, X, Discord, and Signal) solely to detect spam, phishing links, and message categories in real time.</li>
      <li><strong>On-device learning data:</strong> Sender reputation counters and generalized keyword patterns are stored locally on your device using Android SharedPreferences.</li>
      <li><strong>Web app clipboard check (optional, permission-gated):</strong> Only runs when you explicitly paste text or enable clipboard checking.</li>
    </ul>

    <h2>2. Offline-First &amp; Optional Cloud Verification</h2>
    <p>By default, all Android message scanning and learning happen <strong>100% locally on your device</strong>. Zero message contents leave your phone unless you explicitly enable <em>Optional: Cloud Deep Web Verification</em> (or submit text/URLs manually in the web app). When enabled, suspicious text or URLs are transmitted over encrypted HTTPS solely to verify links and known scam reports; we do not permanently store submitted messages on our servers.</p>

    <h2>3. Permissions Used</h2>
    <ul>
      <li><strong>Notification Access (NotificationListenerService):</strong> Core feature to read incoming messaging alerts and announce message types.</li>
      <li><strong>Notifications &amp; Vibration:</strong> To display heads-up safety alerts and vibrate for suspicious messages.</li>
      <li><strong>Internet (optional):</strong> Used only when you opt into Cloud Deep Web Verification or use the web scanner.</li>
      <li><strong>No restricted SMS/Call Log permissions:</strong> The Play Store Edition does not request <code>READ_SMS</code> or <code>RECEIVE_SMS</code>.</li>
    </ul>

    <h2>4. Data Retention &amp; Deletion</h2>
    <p>All learned patterns stay solely on your device. You can permanently erase all locally stored data at any time by tapping <strong>Delete All Local Learned Data</strong> inside the SpamShield AI app, or by uninstalling the app.</p>

    <h2>5. Children's Privacy</h2>
    <p>SpamShield AI is not directed at children under 13 and does not knowingly collect personal information from children.</p>

    <h2>6. Contact</h2>
    <p>If you have questions about this Privacy Policy or data safety practices, please contact the developer at the support email listed on the Google Play Store listing.</p>
    <p style="margin-top:24px"><a href="/">← Back to SpamShield AI</a></p>
  </main>
</body>
</html>`);
});

async function startServer() {
  if (process.env.NODE_ENV !== "production") {
    const { createServer } = await import("vite");
    const vite = await createServer({
      server: { middlewareMode: true, hmr: false },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(__dirname, "dist");
    app.use(express.static(distPath));
    app.get("*", (_req, res) => {
      res.sendFile(path.join(distPath, "index.html"));
    });
  }

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`SpamShield AI server listening on http://localhost:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error("Failed to start server:", err);
  process.exit(1);
});
