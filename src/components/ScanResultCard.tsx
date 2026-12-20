import { useState } from "react";
import { AlertCircle, Ban, Brain, Check, Copy, ExternalLink, Globe, Link2, Phone, ShieldCheck } from "lucide-react";
import { getVerdictStyles } from "../lib/analyzer";
import { ALL_CALLER_TAGS, inferCallerTagFromResult } from "../lib/learner";
import type { CallerTag, MessageScanResult } from "../types";
import { RiskScoreRing, VerdictIcon } from "./VerdictVisuals";

interface ScanResultCardProps {
  result: MessageScanResult;
  onInspectLink?: (url: string) => void;
  isSenderBlocked?: boolean;
  onToggleBlockSender?: (sender: string, note: string) => void;
  onTeachCategory?: (sender: string, message: string, tag: CallerTag) => void;
}

export function ScanResultCard({
  result,
  onInspectLink,
  isSenderBlocked = false,
  onToggleBlockSender,
  onTeachCategory,
}: ScanResultCardProps) {
  const [lang, setLang] = useState<"en" | "hi">("en");
  const [copied, setCopied] = useState(false);
  const [taughtTag, setTaughtTag] = useState<CallerTag | null>(null);

  const suggestedTag = inferCallerTagFromResult(result);

  const styles = getVerdictStyles(result.verdict);

  const handleCopyWarning = async () => {
    try {
      await navigator.clipboard.writeText(result.whatsappWarning);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      setCopied(false);
    }
  };

  return (
    <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl overflow-hidden">
      {/* Verdict Header */}
      <div className={`p-5 sm:p-6 border-b border-slate-200 dark:border-slate-800 ${styles.subtleBg}`}>
        <div className="flex items-start justify-between gap-4">
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-2 text-xs font-medium text-slate-600 dark:text-slate-300">
              <span>{result.channel}</span>
              {result.sender ? (
                <>
                  <span aria-hidden="true">·</span>
                  <span className="font-mono truncate">{result.sender}</span>
                </>
              ) : null}
              <span aria-hidden="true">·</span>
              <span>{result.scamCategory}</span>
            </div>

            <div className={`mt-2 flex items-center gap-2.5 ${styles.textClass}`}>
              <VerdictIcon verdict={result.verdict} className="w-6 h-6 shrink-0" />
              <h2 className="text-2xl font-bold tracking-tight">{styles.label}</h2>
            </div>

            <p className="mt-2.5 text-sm sm:text-[15px] leading-relaxed text-slate-700 dark:text-slate-200 max-w-[65ch]">
              {lang === "en" ? result.summary : result.hinglishSummary}
            </p>

            <div className="mt-3 flex items-center gap-1 p-1 bg-white/80 dark:bg-slate-900/70 border border-slate-200/80 dark:border-slate-800 rounded-lg w-fit">
              <button
                type="button"
                onClick={() => setLang("en")}
                className={`px-3 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  lang === "en"
                    ? "bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-900"
                    : "text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100"
                }`}
              >
                English
              </button>
              <button
                type="button"
                onClick={() => setLang("hi")}
                className={`px-3 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  lang === "hi"
                    ? "bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-900"
                    : "text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100"
                }`}
              >
                Simple Hinglish
              </button>
            </div>
          </div>

          <RiskScoreRing score={result.riskScore} verdict={result.verdict} />
        </div>
      </div>

      {/* Body sections separated by clean hairlines */}
      <div className="divide-y divide-slate-200 dark:divide-slate-800">
        {/* Live Web Research & Sources */}
        {result.researchSummary || (result.sources && result.sources.length > 0) ? (
          <section className="p-5 sm:p-6">
            <div className="flex flex-wrap items-center justify-between gap-2 mb-2.5">
              <h3 className="inline-flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
                <Globe className="w-4 h-4 text-slate-500 dark:text-slate-400" aria-hidden="true" />
                Web verification & sources
              </h3>
              <span className="text-xs text-slate-500 dark:text-slate-400">
                {result.researchUsed
                  ? result.sources && result.sources.length > 0
                    ? `${result.sources.length} ${result.sources.length === 1 ? "source" : "sources"} checked`
                    : "Web search checked"
                  : "Local & AI analysis only"}
              </span>
            </div>
            {result.researchSummary ? (
              <p className="text-sm text-slate-700 dark:text-slate-300 leading-relaxed max-w-[65ch]">
                {result.researchSummary}
              </p>
            ) : null}
            {result.sources && result.sources.length > 0 ? (
              <ul className="mt-3.5 grid grid-cols-1 sm:grid-cols-2 gap-2">
                {result.sources.map((src) => {
                  let host = src.url;
                  try {
                    host = new URL(src.url).hostname.replace(/^www\./, "");
                  } catch {
                    // keep fallback
                  }
                  return (
                    <li key={src.url}>
                      <a
                        href={src.url}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="group flex items-center justify-between gap-2 px-3 py-2.5 rounded-xl bg-slate-50 hover:bg-slate-100 dark:bg-slate-950/70 dark:hover:bg-slate-800/80 border border-slate-200 dark:border-slate-800 transition-colors"
                      >
                        <div className="min-w-0">
                          <div className="text-xs font-medium text-slate-900 dark:text-slate-100 truncate">
                            {src.title}
                          </div>
                          <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400 truncate mt-0.5">
                            {host}
                          </div>
                        </div>
                        <ExternalLink
                          className="w-3.5 h-3.5 text-slate-400 group-hover:text-slate-700 dark:group-hover:text-slate-200 shrink-0"
                          aria-hidden="true"
                        />
                      </a>
                    </li>
                  );
                })}
              </ul>
            ) : null}
          </section>
        ) : null}

        {/* Extracted Links */}
        {result.extractedUrls.length > 0 ? (
          <section className="p-5 sm:p-6">
            <div className="flex items-center justify-between gap-3 mb-3">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Links found in message
              </h3>
              <span className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                {result.extractedUrls.length} {result.extractedUrls.length === 1 ? "link" : "links"}
              </span>
            </div>
            <div className="space-y-3">
              {result.extractedUrls.map((link) => {
                const linkStyle = getVerdictStyles(link.verdict);
                return (
                  <div
                    key={link.originalUrl}
                    className={`p-3.5 rounded-xl border ${linkStyle.borderClass} ${linkStyle.subtleBg}`}
                  >
                    <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
                      <div className="min-w-0">
                        <div className={`text-xs font-semibold ${linkStyle.textClass}`}>
                          {link.indicatorLabel} · Risk {link.riskScore}/100
                        </div>
                        <p className="mt-1 font-mono text-xs sm:text-[13px] text-slate-800 dark:text-slate-200 break-all">
                          {link.originalUrl}
                        </p>
                      </div>
                      {onInspectLink ? (
                        <button
                          type="button"
                          onClick={() => onInspectLink(link.originalUrl)}
                          className="inline-flex items-center gap-1.5 self-start sm:self-center px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-lg hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                        >
                          <Link2 className="w-3.5 h-3.5" aria-hidden="true" />
                          Inspect link
                        </button>
                      ) : null}
                    </div>
                    {link.flags.length > 0 ? (
                      <ul className="mt-2.5 space-y-1 text-xs text-slate-700 dark:text-slate-300">
                        {link.flags.map((flag, i) => (
                          <li key={i} className="leading-relaxed">
                            — {flag}
                          </li>
                        ))}
                      </ul>
                    ) : null}
                  </div>
                );
              })}
            </div>
          </section>
        ) : null}

        {/* Red Flags List */}
        <section className="p-5 sm:p-6">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-3">
            Red flags detected
          </h3>
          {result.redFlags.length === 0 ? (
            <div className="flex items-start gap-2.5 text-sm text-emerald-700 dark:text-emerald-400">
              <ShieldCheck className="w-5 h-5 shrink-0 mt-0.5" aria-hidden="true" />
              <p className="leading-relaxed">
                No phishing or spam red flags were detected in this message. Keep following safe habits and never share OTPs or UPI PINs with anyone.
              </p>
            </div>
          ) : (
            <ul className="space-y-3.5">
              {result.redFlags.map((flag, idx) => {
                const sevClass =
                  flag.severity === "high"
                    ? "text-red-700 dark:text-red-400"
                    : flag.severity === "medium"
                    ? "text-orange-700 dark:text-orange-400"
                    : "text-slate-600 dark:text-slate-400";
                return (
                  <li key={idx} className="flex items-start gap-3">
                    <AlertCircle className={`w-4.5 h-4.5 shrink-0 mt-0.5 ${sevClass}`} aria-hidden="true" />
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
                        <span className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                          {flag.title}
                        </span>
                        <span className={`text-xs font-medium capitalize ${sevClass}`}>
                          {flag.severity} risk
                        </span>
                      </div>
                      {flag.evidence ? (
                        <p className="mt-0.5 font-mono text-xs text-slate-600 dark:text-slate-400 break-words">
                          “{flag.evidence}”
                        </p>
                      ) : null}
                      <p className="mt-1 text-sm text-slate-600 dark:text-slate-300 leading-relaxed">
                        {flag.reason}
                      </p>
                    </div>
                  </li>
                );
              })}
            </ul>
          )}
        </section>

        {/* What To Do Next */}
        <section className="p-5 sm:p-6">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-3">
            What to do next
          </h3>
          <ol className="space-y-2.5 text-sm text-slate-700 dark:text-slate-200">
            {result.advice.map((step, idx) => (
              <li key={idx} className="flex items-start gap-3 leading-relaxed">
                <span className="font-mono text-xs font-semibold text-slate-500 dark:text-slate-400 mt-0.5 tabular-nums w-5 shrink-0">
                  0{idx + 1}.
                </span>
                <span>{step}</span>
              </li>
            ))}
          </ol>

          {result.verdict !== "safe" && result.reportChannels.length > 0 ? (
            <div className="mt-5 pt-4 border-t border-slate-100 dark:border-slate-800/80 grid grid-cols-1 sm:grid-cols-2 gap-3">
              {result.reportChannels.map((ch, idx) => (
                <div key={idx} className="flex items-start gap-2.5 text-xs">
                  <Phone className="w-4 h-4 text-slate-400 dark:text-slate-500 shrink-0 mt-0.5" aria-hidden="true" />
                  <div>
                    <div className="font-semibold text-slate-900 dark:text-slate-100">
                      {ch.label} · <span className="font-mono">{ch.value}</span>
                    </div>
                    <p className="text-slate-500 dark:text-slate-400 mt-0.5">{ch.purpose}</p>
                  </div>
                </div>
              ))}
            </div>
          ) : null}

          <div className="mt-5 pt-4 border-t border-slate-100 dark:border-slate-800/80 flex flex-wrap items-center justify-between gap-3">
            <span className="text-xs text-slate-500 dark:text-slate-400">
              Warn family or block this sender locally
            </span>
            <div className="flex flex-wrap items-center gap-2">
              {result.sender && onToggleBlockSender ? (
                <button
                  type="button"
                  onClick={() => onToggleBlockSender(result.sender, result.scamCategory)}
                  className={`inline-flex items-center gap-1.5 min-h-[40px] px-3.5 text-xs font-medium rounded-lg border transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    isSenderBlocked
                      ? "text-emerald-700 dark:text-emerald-400 border-emerald-200 dark:border-emerald-900 bg-emerald-50 dark:bg-emerald-950/40"
                      : "text-red-700 dark:text-red-400 border-red-200 dark:border-red-900 bg-red-50 dark:bg-red-950/40 hover:bg-red-100 dark:hover:bg-red-950/70"
                  }`}
                >
                  <Ban className="w-3.5 h-3.5" aria-hidden="true" />
                  {isSenderBlocked ? "Sender blocked" : "Block sender"}
                </button>
              ) : null}
              <button
                type="button"
                onClick={handleCopyWarning}
                className="inline-flex items-center gap-2 min-h-[40px] px-4 text-xs font-medium text-slate-900 dark:text-slate-100 bg-slate-100 hover:bg-slate-200 dark:bg-slate-800 dark:hover:bg-slate-700 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                {copied ? (
                  <>
                    <Check className="w-4 h-4 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
                    Copied for WhatsApp
                  </>
                ) : (
                  <>
                    <Copy className="w-4 h-4" aria-hidden="true" />
                    Copy warning summary
                  </>
                )}
              </button>
            </div>
          </div>

          {onTeachCategory ? (
            <div className="mt-5 pt-4 border-t border-slate-100 dark:border-slate-800/80 space-y-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                <span className="inline-flex items-center gap-1.5 font-semibold text-slate-800 dark:text-slate-200">
                  <Brain className="w-3.5 h-3.5 text-slate-500 dark:text-slate-400" aria-hidden="true" />
                  Teach SpamShield what kind of message this was
                </span>
                {taughtTag ? (
                  <span className="text-emerald-700 dark:text-emerald-400 font-medium">
                    Learned as {taughtTag}
                  </span>
                ) : null}
              </div>
              <div className="flex flex-wrap gap-1.5">
                {ALL_CALLER_TAGS.map((tag) => {
                  const active = (taughtTag ?? suggestedTag) === tag;
                  return (
                    <button
                      key={tag}
                      type="button"
                      onClick={() => {
                        onTeachCategory(result.sender, result.message, tag);
                        setTaughtTag(tag);
                      }}
                      className={`min-h-[34px] px-3 text-xs font-medium rounded-lg border transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                        active
                          ? "bg-slate-900 text-white border-slate-900 dark:bg-slate-100 dark:text-slate-950 dark:border-slate-100"
                          : "text-slate-700 dark:text-slate-300 border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800"
                      }`}
                    >
                      {tag}
                    </button>
                  );
                })}
              </div>
            </div>
          ) : null}
        </section>
      </div>
    </div>
  );
}
