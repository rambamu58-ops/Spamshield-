import { useMemo, useState } from "react";
import { CheckCircle2, ExternalLink, Globe, Link2, ShieldAlert, AlertTriangle, RotateCcw, Sparkles } from "lucide-react";
import { LINK_PRESETS } from "../data/presets";
import { getSpokenMessage } from "../lib/alerts";
import { analyzeMessageUrls, analyzeUrl, extractUrls, getVerdictStyles } from "../lib/analyzer";
import type { AlertSettings, IncomingAlert, LinkAiInsight, UrlAnalysis } from "../types";
import { RiskScoreRing, VerdictIcon } from "./VerdictVisuals";

interface LinkCheckerProps {
  prefillUrl?: string;
  onSaveLinkHistory?: (input: string, urls: UrlAnalysis[], aiInsight?: LinkAiInsight) => void;
  alertSettings: AlertSettings;
  onTriggerAlert: (alert: IncomingAlert) => void;
}

export function LinkChecker({
  prefillUrl = "",
  onSaveLinkHistory,
  alertSettings,
  onTriggerAlert,
}: LinkCheckerProps) {
  const [input, setInput] = useState(prefillUrl);
  const [urls, setUrls] = useState<UrlAnalysis[]>(() => {
    if (!prefillUrl.trim()) return [];
    const extracted = analyzeMessageUrls(prefillUrl);
    return extracted.length > 0 ? extracted : [analyzeUrl(prefillUrl)];
  });
  const [aiInsight, setAiInsight] = useState<LinkAiInsight | null>(null);
  const [aiLoading, setAiLoading] = useState(false);
  const [aiError, setAiError] = useState<string | null>(null);
  const [lang, setLang] = useState<"en" | "hi">("en");

  const highestResult = useMemo(() => {
    if (urls.length === 0) return null;
    return urls.reduce((max, curr) => (curr.riskScore > max.riskScore ? curr : max), urls[0]);
  }, [urls]);

  const emitLinkAlert = (analyzed: UrlAnalysis[], rawText: string) => {
    if (analyzed.length === 0) return;
    const worst = analyzed.reduce((m, c) => (c.riskScore > m.riskScore ? c : m), analyzed[0]);
    onTriggerAlert({
      id: `lnk_alert_${Date.now()}`,
      verdict: worst.verdict,
      riskScore: worst.riskScore,
      title:
        worst.verdict === "phishing"
          ? "Dangerous Link Detected"
          : worst.verdict === "spam"
          ? "Suspicious Link"
          : "Link Looks Safe",
      message: rawText,
      channel: "SMS",
      reasons: worst.flags.slice(0, 1),
      spokenText: getSpokenMessage(worst.verdict, worst.riskScore, alertSettings.language),
    });
  };

  const runCheck = async (value: string, triggerAi = true) => {
    const trimmed = value.trim();
    if (!trimmed) return;

    const extractedList = extractUrls(trimmed);
    const analyzed =
      extractedList.length > 0 ? extractedList.map(analyzeUrl) : [analyzeUrl(trimmed)];

    setUrls(analyzed);
    setAiInsight(null);
    setAiError(null);
    emitLinkAlert(analyzed, trimmed);

    if (!triggerAi) {
      onSaveLinkHistory?.(trimmed, analyzed);
      return;
    }

    setAiLoading(true);
    try {
      const response = await fetch("/api/check-link", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          url: trimmed,
          staticFindings: analyzed.map((u) => ({
            url: u.originalUrl,
            hostname: u.hostname,
            isIpAddress: u.isIpAddress,
            isShortener: u.isShortener,
            spoofedBrand: u.spoofedBrand,
            riskScore: u.riskScore,
            flags: u.flags,
          })),
        }),
      });
      const data = await response.json();
      if (!response.ok) {
        throw new Error(data?.error || "Could not fetch AI context.");
      }
      setAiInsight(data);
      onSaveLinkHistory?.(trimmed, analyzed, data);
    } catch (err: unknown) {
      setAiError(err instanceof Error ? err.message : "AI context unavailable.");
      onSaveLinkHistory?.(trimmed, analyzed);
    } finally {
      setAiLoading(false);
    }
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    void runCheck(input, true);
  };

  const handleClear = () => {
    setInput("");
    setUrls([]);
    setAiInsight(null);
    setAiError(null);
  };

  return (
    <div className="space-y-8">
      <div className="max-w-2xl">
        <h1 className="text-3xl sm:text-4xl font-bold tracking-tight text-slate-900 dark:text-white">
          Link risk checker
        </h1>
        <p className="mt-2.5 text-sm sm:text-base text-slate-600 dark:text-slate-400 leading-relaxed">
          Paste a single URL or an entire message with multiple links. We extract every link safely without opening it, flag raw IP addresses, known shorteners, spoofed Indian brands, and risky file downloads.
        </p>
      </div>

      <form
        onSubmit={handleSubmit}
        className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl p-5 sm:p-6 space-y-4"
      >
        <div className="flex flex-col sm:flex-row gap-3">
          <div className="relative flex-1">
            <label htmlFor="link-check-input" className="sr-only">
              URL or message containing links
            </label>
            <input
              id="link-check-input"
              type="text"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="Paste a link or SMS text (e.g. https://bit.ly/3xPowerBill)"
              className="w-full h-12 px-4 text-sm font-mono bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-200 dark:border-slate-800 rounded-xl placeholder:text-slate-400 dark:placeholder:text-slate-600 focus:outline-none focus:ring-2 focus:ring-slate-900 dark:focus:ring-slate-400"
            />
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="submit"
              disabled={!input.trim() || aiLoading}
              className="flex-1 sm:flex-initial h-12 px-6 inline-flex items-center justify-center gap-2 text-sm font-semibold text-white bg-slate-900 hover:bg-slate-800 disabled:bg-slate-300 dark:bg-slate-100 dark:text-slate-950 dark:hover:bg-white dark:disabled:bg-slate-800 dark:disabled:text-slate-500 rounded-xl transition-colors whitespace-nowrap cursor-pointer disabled:cursor-not-allowed"
            >
              <Link2 className="w-4 h-4" aria-hidden="true" />
              {aiLoading ? "Researching..." : "Check & verify"}
            </button>
            {input || urls.length > 0 ? (
              <button
                type="button"
                onClick={handleClear}
                aria-label="Clear link input"
                className="h-12 w-12 inline-flex items-center justify-center text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100 bg-slate-100 hover:bg-slate-200 dark:bg-slate-800 dark:hover:bg-slate-700 rounded-xl transition-colors cursor-pointer shrink-0"
              >
                <RotateCcw className="w-4 h-4" aria-hidden="true" />
              </button>
            ) : null}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 pt-1">
          <span className="text-xs text-slate-500 dark:text-slate-400 mr-1">Test links:</span>
          {LINK_PRESETS.map((preset) => (
            <button
              key={preset.url}
              type="button"
              onClick={() => {
                setInput(preset.url);
                void runCheck(preset.url, true);
              }}
              className="min-h-[34px] px-3 text-xs font-medium text-slate-700 dark:text-slate-300 bg-slate-100 hover:bg-slate-200 dark:bg-slate-800 dark:hover:bg-slate-700 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              {preset.label}
            </button>
          ))}
        </div>
      </form>

      {highestResult ? (
        <div className="space-y-6">
          {/* Overall Summary */}
          {(() => {
            const overallVerdict = aiInsight?.verdict ?? highestResult.verdict;
            const overallScore = aiInsight ? Math.max(aiInsight.riskScore, highestResult.riskScore) : highestResult.riskScore;
            const style = getVerdictStyles(overallVerdict);
            return (
              <div className={`p-5 sm:p-6 rounded-2xl border ${style.borderClass} ${style.subtleBg}`}>
                <div className="flex items-start justify-between gap-4">
                  <div className="min-w-0 flex-1">
                    <div className="text-xs font-medium text-slate-600 dark:text-slate-300 tabular-nums">
                      {urls.length} {urls.length === 1 ? "URL extracted" : "URLs extracted"} · Color indicator: {style.colorName} ({highestResult.indicatorHex})
                    </div>
                    <div className={`mt-2 flex items-center gap-2.5 ${style.textClass}`}>
                      <VerdictIcon verdict={overallVerdict} className="w-6 h-6 shrink-0" />
                      <h2 className="text-2xl font-bold tracking-tight">{style.label}</h2>
                    </div>

                    {aiInsight ? (
                      <div className="mt-2.5 space-y-3">
                        <p className="text-sm sm:text-[15px] text-slate-700 dark:text-slate-200 leading-relaxed max-w-[65ch]">
                          {lang === "en" ? aiInsight.summary : aiInsight.hinglishSummary}
                        </p>
                        <div className="flex items-center gap-1 p-1 bg-white/80 dark:bg-slate-900/70 border border-slate-200/80 dark:border-slate-800 rounded-lg w-fit">
                          <button
                            type="button"
                            onClick={() => setLang("en")}
                            className={`px-3 py-1 text-xs font-medium rounded-md cursor-pointer ${
                              lang === "en"
                                ? "bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-900"
                                : "text-slate-600 dark:text-slate-400"
                            }`}
                          >
                            English
                          </button>
                          <button
                            type="button"
                            onClick={() => setLang("hi")}
                            className={`px-3 py-1 text-xs font-medium rounded-md cursor-pointer ${
                              lang === "hi"
                                ? "bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-900"
                                : "text-slate-600 dark:text-slate-400"
                            }`}
                          >
                            Simple Hinglish
                          </button>
                        </div>
                      </div>
                    ) : (
                      <p className="mt-2.5 text-sm text-slate-700 dark:text-slate-200 leading-relaxed max-w-[65ch]">
                        {highestResult.advice}
                      </p>
                    )}

                    {aiError ? (
                      <p className="mt-2 text-xs text-slate-600 dark:text-slate-400">
                        {aiError}
                      </p>
                    ) : null}
                  </div>
                  <RiskScoreRing score={overallScore} verdict={overallVerdict} />
                </div>

                {aiInsight && aiInsight.advice.length > 0 ? (
                  <div className="mt-5 pt-4 border-t border-slate-200/70 dark:border-slate-800/70 space-y-4">
                    {aiInsight.researchSummary ? (
                      <div>
                        <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-900 dark:text-slate-100 mb-1.5">
                          <Globe className="w-3.5 h-3.5" aria-hidden="true" />
                          Web verification
                        </div>
                        <p className="text-sm text-slate-700 dark:text-slate-200 leading-relaxed max-w-[65ch]">
                          {aiInsight.researchSummary}
                        </p>
                      </div>
                    ) : null}

                    {aiInsight.sources && aiInsight.sources.length > 0 ? (
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                        {aiInsight.sources.map((src) => {
                          let host = src.url;
                          try {
                            host = new URL(src.url).hostname.replace(/^www\./, "");
                          } catch {
                            // keep fallback
                          }
                          return (
                            <a
                              key={src.url}
                              href={src.url}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="group flex items-center justify-between gap-2 px-3 py-2 rounded-xl bg-white/80 hover:bg-white dark:bg-slate-900/70 dark:hover:bg-slate-900 border border-slate-200/80 dark:border-slate-800 transition-colors"
                            >
                              <div className="min-w-0">
                                <div className="text-xs font-medium text-slate-900 dark:text-slate-100 truncate">
                                  {src.title}
                                </div>
                                <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400 truncate">
                                  {host}
                                </div>
                              </div>
                              <ExternalLink
                                className="w-3.5 h-3.5 text-slate-400 group-hover:text-slate-700 dark:group-hover:text-slate-200 shrink-0"
                                aria-hidden="true"
                              />
                            </a>
                          );
                        })}
                      </div>
                    ) : null}

                    <div>
                      <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-900 dark:text-slate-100 mb-2">
                        <Sparkles className="w-3.5 h-3.5" aria-hidden="true" />
                        Recommended action
                      </div>
                      <ul className="space-y-1.5 text-sm text-slate-700 dark:text-slate-200">
                        {aiInsight.advice.map((step, idx) => (
                          <li key={idx} className="leading-relaxed">
                            — {step}
                          </li>
                        ))}
                      </ul>
                    </div>
                  </div>
                ) : null}
              </div>
            );
          })()}

          {/* Detailed Per-URL Breakdown */}
          <div className="space-y-4">
            {urls.map((item) => {
              const s = getVerdictStyles(item.verdict);
              return (
                <article
                  key={item.originalUrl}
                  className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl overflow-hidden"
                >
                  <div className="p-5 sm:p-6 border-b border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-slate-500 dark:text-slate-400">
                        <span className={`font-semibold ${s.textClass}`}>{item.indicatorLabel}</span>
                        <span aria-hidden="true">·</span>
                        <span className="font-mono">Host: {item.hostname || "unknown"}</span>
                        {item.isIpAddress ? (
                          <>
                            <span aria-hidden="true">·</span>
                            <span className="text-red-700 dark:text-red-400 font-medium">Raw IP address</span>
                          </>
                        ) : null}
                        {item.isShortener ? (
                          <>
                            <span aria-hidden="true">·</span>
                            <span className="text-orange-700 dark:text-orange-400 font-medium">URL shortener</span>
                          </>
                        ) : null}
                        {item.spoofedBrand ? (
                          <>
                            <span aria-hidden="true">·</span>
                            <span className="text-red-700 dark:text-red-400 font-medium">
                              Spoofs {item.spoofedBrand}
                            </span>
                          </>
                        ) : null}
                      </div>
                      <p className="mt-1.5 font-mono text-sm text-slate-900 dark:text-slate-100 break-all">
                        {item.originalUrl}
                      </p>
                    </div>
                    <span className={`font-mono text-lg font-bold tabular-nums shrink-0 ${s.textClass}`}>
                      {item.riskScore}/100
                    </span>
                  </div>

                  <div className="divide-y divide-slate-100 dark:divide-slate-800/80">
                    {item.signals.map((sig, i) => {
                      const SigIcon =
                        sig.status === "danger"
                          ? ShieldAlert
                          : sig.status === "warning"
                          ? AlertTriangle
                          : CheckCircle2;
                      const sigColor =
                        sig.status === "danger"
                          ? "text-red-600 dark:text-red-400"
                          : sig.status === "warning"
                          ? "text-orange-600 dark:text-orange-400"
                          : "text-emerald-600 dark:text-emerald-400";
                      return (
                        <div key={i} className="px-5 sm:px-6 py-3 flex items-start gap-3 text-sm">
                          <SigIcon className={`w-4 h-4 shrink-0 mt-0.5 ${sigColor}`} aria-hidden="true" />
                          <div className="min-w-0 flex-1 flex flex-col sm:flex-row sm:items-baseline sm:justify-between gap-1">
                            <span className="font-medium text-slate-900 dark:text-slate-100 shrink-0">
                              {sig.name}
                            </span>
                            <span className="text-xs sm:text-sm text-slate-600 dark:text-slate-400 sm:text-right">
                              {sig.detail}
                            </span>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </article>
              );
            })}
          </div>
        </div>
      ) : (
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl p-6 sm:p-8 grid grid-cols-1 md:grid-cols-3 gap-6">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Domain & brand spoofing
            </h2>
            <p className="mt-1.5 text-sm text-slate-600 dark:text-slate-400 leading-relaxed">
              Detects lookalike links imitating SBI, HDFC, ICICI, Paytm, PhonePe, India Post, UIDAI, BESCOM, and Fastag on unofficial domains like .xyz or .top.
            </p>
          </div>
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              IP addresses & shorteners
            </h2>
            <p className="mt-1.5 text-sm text-slate-600 dark:text-slate-400 leading-relaxed">
              Flags raw IP hosts (IPv4/IPv6), non-standard ports, and 30+ URL shorteners such as bit.ly, tinyurl.com, cutt.ly, and rb.gy that hide destinations.
            </p>
          </div>
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              APK & redirect traps
            </h2>
            <p className="mt-1.5 text-sm text-slate-600 dark:text-slate-400 leading-relaxed">
              Catches direct Android .apk downloads, embedded @ redirect syntax, punycode lookalikes, and urgent keywords like kyc, refund, or electricity cut.
            </p>
          </div>
        </div>
      )}
    </div>
  );
}
