import { useMemo, useState } from "react";
import { Ban, BellRing, ClipboardPaste, RotateCcw, ScanSearch } from "lucide-react";
import { MESSAGE_PRESETS } from "../data/presets";
import { getSpokenMessage, instantHeuristicScan } from "../lib/alerts";
import { analyzeMessageUrls, getVerdictStyles } from "../lib/analyzer";
import type {
  AlertSettings,
  BlockedSender,
  CallerTag,
  HistoryItem,
  IncomingAlert,
  MessageChannel,
  MessageScanResult,
  SamplePreset,
  Verdict,
} from "../types";
import { PWAInstallButton } from "./PWAInstallButton";
import { ScanResultCard } from "./ScanResultCard";
import { ShareLinkButton } from "./ShareLinkButton";
import { VerdictIcon } from "./VerdictVisuals";

interface MessageScannerProps {
  onSaveResult: (result: MessageScanResult) => void;
  onInspectLink: (url: string) => void;
  onOpenAlerts: () => void;
  initialResult?: MessageScanResult | null;
  prefillMessage?: { channel: MessageChannel; sender: string; message: string } | null;
  alertSettings: AlertSettings;
  onUpdateAlertSettings: (next: AlertSettings) => void;
  onTriggerAlert: (alert: IncomingAlert) => void;
  onTeachCategory: (sender: string, message: string, tag: CallerTag) => void;
  history: HistoryItem[];
  blockedSenders: BlockedSender[];
  onToggleBlockSender: (sender: string, note: string) => void;
}

const CHANNELS: MessageChannel[] = ["SMS", "WhatsApp", "Email"];
const INBOX_FILTERS: Array<{ id: "all" | Verdict; label: string }> = [
  { id: "all", label: "All" },
  { id: "phishing", label: "Phishing" },
  { id: "spam", label: "Spam" },
  { id: "safe", label: "Safe" },
];

export function MessageScanner({
  onSaveResult,
  onInspectLink,
  onOpenAlerts,
  initialResult,
  prefillMessage,
  alertSettings,
  onUpdateAlertSettings,
  onTriggerAlert,
  onTeachCategory,
  history,
  blockedSenders,
  onToggleBlockSender,
}: MessageScannerProps) {
  const [channel, setChannel] = useState<MessageChannel>(
    prefillMessage?.channel ?? initialResult?.channel ?? "SMS"
  );
  const [sender, setSender] = useState(prefillMessage?.sender ?? initialResult?.sender ?? "");
  const [message, setMessage] = useState(prefillMessage?.message ?? initialResult?.message ?? "");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<MessageScanResult | null>(initialResult ?? null);
  const [inboxFilter, setInboxFilter] = useState<"all" | Verdict>("all");
  const [askReadConsent, setAskReadConsent] = useState(false);

  const liveUrlPreview = useMemo(() => analyzeMessageUrls(message), [message]);

  const normalizedBlocked = useMemo(
    () => new Set(blockedSenders.map((b) => b.sender.trim().toLowerCase())),
    [blockedSenders]
  );

  const isCurrentSenderBlocked =
    sender.trim().length > 0 && normalizedBlocked.has(sender.trim().toLowerCase());

  const stats = useMemo(() => {
    const phishing = history.filter((h) => h.verdict === "phishing").length;
    const spam = history.filter((h) => h.verdict === "spam").length;
    const safe = history.filter((h) => h.verdict === "safe").length;
    return { total: history.length, phishing, spam, safe };
  }, [history]);

  const smartInbox = useMemo(() => {
    const userRows = history
      .filter((h) => h.type === "message" && h.messageResult)
      .slice(0, 6)
      .map((h) => ({
        id: h.id,
        sender: h.messageResult?.sender || h.channel || "Unknown",
        channel: h.messageResult?.channel || "SMS",
        message: h.messageResult?.message || h.preview,
        verdict: h.verdict,
        riskScore: h.riskScore,
        label: h.title,
        isSample: false,
        fullResult: h.messageResult,
      }));

    const sampleRows = MESSAGE_PRESETS.map((p) => {
      const quick = instantHeuristicScan(p.message, p.channel, p.sender, alertSettings.language);
      return {
        id: `sample_${p.id}`,
        sender: p.sender,
        channel: p.channel,
        message: p.message,
        verdict: p.expectedHint,
        riskScore: quick.riskScore,
        label: p.label,
        isSample: true,
        preset: p,
      };
    });

    const combined = userRows.length > 0 ? [...userRows, ...sampleRows.slice(0, 4)] : sampleRows;
    return combined.filter((row) => inboxFilter === "all" || row.verdict === inboxFilter);
  }, [history, inboxFilter, alertSettings.language]);

  const fireInstantPreAlert = (text: string, ch: MessageChannel, snd: string) => {
    if (!alertSettings.autoScanOnPaste || text.trim().length < 6) return;
    const cleanSender = snd.trim().toLowerCase();
    if (cleanSender && normalizedBlocked.has(cleanSender)) {
      onTriggerAlert({
        id: `blk_${Date.now()}`,
        verdict: "phishing",
        riskScore: 100,
        title: "Blocked Sender Alert",
        message: text,
        channel: ch,
        sender: snd.trim(),
        reasons: [`${snd.trim()} is in your personal blocklist.`],
        spokenText: getSpokenMessage("phishing", 100, alertSettings.language, "Blocked Sender"),
      });
      return;
    }
    const preAlert = instantHeuristicScan(text, ch, snd, alertSettings.language);
    onTriggerAlert(preAlert);
  };

  const runDeepScan = async (
    textToScan: string,
    ch: MessageChannel,
    snd: string
  ) => {
    const trimmed = textToScan.trim();
    if (trimmed.length < 4) {
      setError("Paste a suspicious SMS, WhatsApp, or email message before scanning.");
      return;
    }

    setLoading(true);
    setError(null);

    const extractedUrls = analyzeMessageUrls(trimmed);

    try {
      const response = await fetch("/api/scan-message", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          channel: ch,
          sender: snd.trim(),
          message: trimmed,
          linkReport: extractedUrls.map((u) => ({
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
        throw new Error(data?.error || "Could not analyze this message right now.");
      }

      const senderBlocked =
        snd.trim().length > 0 && normalizedBlocked.has(snd.trim().toLowerCase());

      const fullResult: MessageScanResult = {
        ...data,
        verdict: senderBlocked ? "phishing" : data.verdict,
        riskScore: senderBlocked ? 100 : data.riskScore,
        redFlags: senderBlocked
          ? [
              {
                title: "Blocked sender",
                evidence: snd.trim(),
                reason: "You previously blocked this sender on SpamShield AI.",
                severity: "high",
              },
              ...(data.redFlags || []),
            ]
          : data.redFlags,
        extractedUrls,
        channel: ch,
        sender: snd.trim(),
        message: trimmed,
        scannedAt: new Date().toISOString(),
      };
      setResult(fullResult);
      onSaveResult(fullResult);
      onTriggerAlert({
        id: `scan_${Date.now()}`,
        verdict: fullResult.verdict,
        riskScore: fullResult.riskScore,
        title: senderBlocked
          ? "Blocked Sender Alert"
          : fullResult.verdict === "phishing"
          ? "Phishing Risk Verified"
          : fullResult.verdict === "spam"
          ? "Likely Spam Verified"
          : "Verified Safe",
        message: fullResult.message,
        channel: fullResult.channel,
        sender: fullResult.sender || undefined,
        reasons: fullResult.redFlags.slice(0, 1).map((f) => f.title),
        spokenText: getSpokenMessage(
          fullResult.verdict,
          fullResult.riskScore,
          alertSettings.language,
          fullResult.scamCategory
        ),
      });
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : "Network error. Please try again.";
      setError(msg);
    } finally {
      setLoading(false);
    }
  };

  const readClipboardAndScan = async () => {
    try {
      const text = await navigator.clipboard.readText();
      if (text) {
        setMessage(text);
        setError(null);
        fireInstantPreAlert(text, channel, sender);
        if (alertSettings.autoScanOnPaste && text.trim().length >= 8) {
          void runDeepScan(text, channel, sender);
        }
      }
    } catch {
      setError("Clipboard access was blocked by the browser. Please paste directly into the box.");
    }
  };

  const handlePaste = async () => {
    if (!alertSettings.messageReadPermission) {
      setAskReadConsent(true);
      return;
    }
    await readClipboardAndScan();
  };

  const handleGrantConsentAndPaste = async () => {
    onUpdateAlertSettings({
      ...alertSettings,
      messageReadPermission: true,
    });
    setAskReadConsent(false);
    await readClipboardAndScan();
  };

  const handlePreset = (preset: SamplePreset) => {
    setChannel(preset.channel);
    setSender(preset.sender);
    setMessage(preset.message);
    setResult(null);
    setError(null);
    fireInstantPreAlert(preset.message, preset.channel, preset.sender);
    void runDeepScan(preset.message, preset.channel, preset.sender);
  };

  const handleClear = () => {
    setMessage("");
    setSender("");
    setResult(null);
    setError(null);
  };

  const handleScan = (e?: React.FormEvent) => {
    e?.preventDefault();
    void runDeepScan(message, channel, sender);
  };

  return (
    <div className="space-y-6 sm:space-y-8">
      {/* Daily Shield Overview Row (Truecaller-style home header) */}
      <section className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div>
          <h1 className="text-3xl sm:text-4xl font-bold tracking-tight text-slate-900 dark:text-white">
            Daily protection hub
          </h1>
          <p className="mt-2 text-sm sm:text-base text-slate-600 dark:text-slate-400 max-w-2xl leading-relaxed">
            Paste any SMS, WhatsApp forward, or email to spot phishing and spam fast, block repeat scammers, and get instant vibration and voice alerts.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 self-start md:self-auto shrink-0">
          <button
            type="button"
            onClick={onOpenAlerts}
            className="inline-flex items-center gap-2 min-h-[42px] px-4 text-xs font-semibold text-slate-800 dark:text-slate-100 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-xl transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <BellRing className="w-4 h-4 text-slate-600 dark:text-slate-300" aria-hidden="true" />
            Alerts: {alertSettings.vibrate || alertSettings.voice ? "Ready" : "Muted"} ·{" "}
            {alertSettings.language === "hi" ? "Hinglish" : "English"}
          </button>
          <ShareLinkButton compact />
          <PWAInstallButton compact />
        </div>
      </section>

      {/* Compact Real Stats Strip */}
      <section
        aria-label="Your local scan summary"
        className="grid grid-cols-2 sm:grid-cols-4 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl divide-y sm:divide-y-0 sm:divide-x divide-slate-200 dark:divide-slate-800"
      >
        <div className="p-4 sm:p-5">
          <div className="text-xs text-slate-500 dark:text-slate-400">Checked on device</div>
          <div className="mt-1 font-mono text-2xl font-bold text-slate-900 dark:text-white tabular-nums">
            {stats.total}
          </div>
        </div>
        <div className="p-4 sm:p-5">
          <div className="text-xs text-red-700 dark:text-red-400">Phishing flagged</div>
          <div className="mt-1 font-mono text-2xl font-bold text-red-700 dark:text-red-400 tabular-nums">
            {stats.phishing}
          </div>
        </div>
        <div className="p-4 sm:p-5">
          <div className="text-xs text-orange-700 dark:text-orange-400">Spam flagged</div>
          <div className="mt-1 font-mono text-2xl font-bold text-orange-700 dark:text-orange-400 tabular-nums">
            {stats.spam}
          </div>
        </div>
        <div className="p-4 sm:p-5">
          <div className="text-xs text-slate-500 dark:text-slate-400">Blocked senders</div>
          <div className="mt-1 font-mono text-2xl font-bold text-slate-900 dark:text-white tabular-nums">
            {blockedSenders.length}
          </div>
        </div>
      </section>

      {/* Main Split: Quick Lookup & Smart Inbox / Result */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 lg:gap-8 items-start">
        {/* Left: Quick Message Lookup */}
        <form
          onSubmit={handleScan}
          className="lg:col-span-5 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl p-5 sm:p-6 space-y-4"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Quick check
            </h2>
            <div className="inline-flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-lg">
              {CHANNELS.map((ch) => (
                <button
                  key={ch}
                  type="button"
                  onClick={() => setChannel(ch)}
                  className={`min-h-[32px] px-2.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    channel === ch
                      ? "bg-white text-slate-900 shadow-xs dark:bg-slate-950 dark:text-white"
                      : "text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100"
                  }`}
                >
                  {ch}
                </button>
              ))}
            </div>
          </div>

          <div>
            <label
              htmlFor="sender-input"
              className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1.5"
            >
              Sender ID or number <span className="font-normal text-slate-400">(optional)</span>
            </label>
            <input
              id="sender-input"
              type="text"
              value={sender}
              onChange={(e) => setSender(e.target.value)}
              placeholder={
                channel === "Email"
                  ? "alerts@hdfc-verify.xyz"
                  : channel === "WhatsApp"
                  ? "+91 98111 44552"
                  : "VM-SBIINB or +91 81004..."
              }
              className="w-full h-11 px-3.5 text-sm font-mono bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-200 dark:border-slate-800 rounded-xl placeholder:text-slate-400 dark:placeholder:text-slate-600 focus:outline-none focus:ring-2 focus:ring-slate-900 dark:focus:ring-slate-400"
            />
            {isCurrentSenderBlocked ? (
              <p className="mt-1.5 flex items-center gap-1.5 text-xs font-medium text-red-700 dark:text-red-400">
                <Ban className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                This sender is in your blocked list.
              </p>
            ) : null}
          </div>

          <div>
            <div className="flex items-center justify-between gap-2 mb-1.5">
              <label
                htmlFor="message-input"
                className="text-xs font-semibold text-slate-700 dark:text-slate-300"
              >
                Message text
              </label>
              <div className="flex items-center gap-3">
                <button
                  type="button"
                  onClick={handlePaste}
                  className="inline-flex items-center gap-1 text-xs font-semibold text-slate-800 hover:text-slate-950 dark:text-slate-200 dark:hover:text-white cursor-pointer"
                >
                  <ClipboardPaste className="w-3.5 h-3.5" aria-hidden="true" />
                  Paste & alert
                </button>
                {message || result ? (
                  <button
                    type="button"
                    onClick={handleClear}
                    className="inline-flex items-center gap-1 text-xs font-medium text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100 cursor-pointer"
                  >
                    <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
                    Clear
                  </button>
                ) : null}
              </div>
            </div>

            <textarea
              id="message-input"
              rows={5}
              value={message}
              onChange={(e) => {
                setMessage(e.target.value);
                if (error) setError(null);
              }}
              onPaste={(e) => {
                const pasted = e.clipboardData?.getData("text");
                if (pasted) {
                  setTimeout(() => {
                    fireInstantPreAlert(pasted, channel, sender);
                    if (alertSettings.autoScanOnPaste && pasted.trim().length >= 8) {
                      void runDeepScan(pasted, channel, sender);
                    }
                  }, 60);
                }
              }}
              placeholder="Paste any suspicious SMS, WhatsApp, or email here..."
              className="w-full p-3.5 text-sm leading-relaxed bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-200 dark:border-slate-800 rounded-xl placeholder:text-slate-400 dark:placeholder:text-slate-600 focus:outline-none focus:ring-2 focus:ring-slate-900 dark:focus:ring-slate-400 resize-y min-h-[132px]"
            />

            <div className="mt-1.5 flex items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span className="tabular-nums">{message.length} / 4000</span>
              <span>
                {liveUrlPreview.length > 0
                  ? `${liveUrlPreview.length} ${liveUrlPreview.length === 1 ? "link" : "links"} detected`
                  : "No links yet"}
              </span>
            </div>
          </div>

          {askReadConsent ? (
            <div
              role="dialog"
              aria-label="Message read permission request"
              className="p-3.5 rounded-xl bg-slate-100 dark:bg-slate-800/80 border border-slate-200 dark:border-slate-700 space-y-2.5"
            >
              <p className="text-xs sm:text-sm text-slate-800 dark:text-slate-100 leading-relaxed">
                <strong>Permission needed:</strong> Allow SpamShield AI to read your copied message so it can check for spam, promotion, or scam patterns and learn on your device?
              </p>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => void handleGrantConsentAndPaste()}
                  className="min-h-[36px] px-3.5 text-xs font-semibold text-white bg-slate-900 hover:bg-slate-800 dark:bg-slate-100 dark:text-slate-950 dark:hover:bg-white rounded-lg transition-colors cursor-pointer"
                >
                  Allow & scan
                </button>
                <button
                  type="button"
                  onClick={() => setAskReadConsent(false)}
                  className="min-h-[36px] px-3 text-xs font-medium text-slate-600 hover:text-slate-900 dark:text-slate-300 dark:hover:text-white cursor-pointer"
                >
                  Not now
                </button>
              </div>
            </div>
          ) : null}

          {error ? (
            <div
              role="alert"
              className="p-3 rounded-xl bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900/70 text-xs sm:text-sm text-red-700 dark:text-red-300"
            >
              {error}
            </div>
          ) : null}

          <button
            type="submit"
            disabled={loading || message.trim().length < 4}
            className="w-full h-12 inline-flex items-center justify-center gap-2 text-sm font-semibold text-white bg-slate-900 hover:bg-slate-800 disabled:bg-slate-300 dark:bg-slate-100 dark:text-slate-950 dark:hover:bg-white dark:disabled:bg-slate-800 dark:disabled:text-slate-500 rounded-xl transition-colors cursor-pointer disabled:cursor-not-allowed"
          >
            <ScanSearch className="w-4.5 h-4.5" aria-hidden="true" />
            {loading ? "Researching web sources..." : "Scan & verify message"}
          </button>

          {liveUrlPreview.length > 0 && !result ? (
            <div className="pt-3 border-t border-slate-100 dark:border-slate-800 space-y-2">
              {liveUrlPreview.map((link) => {
                const ls = getVerdictStyles(link.verdict);
                return (
                  <div
                    key={link.originalUrl}
                    className={`p-3 rounded-xl border ${ls.borderClass} ${ls.subtleBg}`}
                  >
                    <div className={`text-xs font-semibold ${ls.textClass}`}>
                      {link.indicatorLabel} · {link.riskScore}/100
                    </div>
                    <div className="font-mono text-xs text-slate-700 dark:text-slate-200 break-all mt-0.5">
                      {link.originalUrl}
                    </div>
                  </div>
                );
              })}
            </div>
          ) : null}
        </form>

        {/* Right: Active Scan Result OR Truecaller-Style Smart Inbox */}
        <div className="lg:col-span-7 space-y-6">
          {loading ? (
            <div
              aria-live="polite"
              className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl p-6 space-y-5"
            >
              <div className="space-y-1">
                <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Searching web sources & verifying message...
                </div>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Checking sender ID, official Indian domains, scam reports, and message intent.
                </p>
              </div>
              <div className="space-y-5 animate-pulse">
                <div className="flex items-start justify-between gap-4">
                  <div className="space-y-2.5 flex-1">
                    <div className="h-3 w-36 bg-slate-200 dark:bg-slate-800 rounded" />
                    <div className="h-7 w-48 bg-slate-200 dark:bg-slate-800 rounded" />
                    <div className="h-4 w-full bg-slate-200 dark:bg-slate-800 rounded" />
                  </div>
                  <div className="w-22 h-22 rounded-full bg-slate-200 dark:bg-slate-800 shrink-0" />
                </div>
                <div className="h-px bg-slate-200 dark:bg-slate-800" />
                <div className="space-y-3">
                  <div className="h-12 w-full bg-slate-100 dark:bg-slate-800/60 rounded-xl" />
                  <div className="h-12 w-full bg-slate-100 dark:bg-slate-800/60 rounded-xl" />
                </div>
              </div>
            </div>
          ) : result ? (
            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Analysis report
                </h2>
                <button
                  type="button"
                  onClick={() => setResult(null)}
                  className="text-xs font-medium text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-white cursor-pointer"
                >
                  Back to smart inbox
                </button>
              </div>
              <ScanResultCard
                result={result}
                onInspectLink={onInspectLink}
                isSenderBlocked={
                  result.sender.trim().length > 0 &&
                  normalizedBlocked.has(result.sender.trim().toLowerCase())
                }
                onToggleBlockSender={onToggleBlockSender}
                onTeachCategory={onTeachCategory}
              />
            </div>
          ) : (
            <section
              aria-labelledby="smart-inbox-heading"
              className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl overflow-hidden"
            >
              <div className="p-4 sm:p-5 border-b border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div>
                  <h2
                    id="smart-inbox-heading"
                    className="text-base font-semibold text-slate-900 dark:text-slate-100"
                  >
                    Smart message feed
                  </h2>
                  <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                    Tap any message to load it, hear the instant alert, and inspect it.
                  </p>
                </div>

                <div className="inline-flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-lg self-start sm:self-auto">
                  {INBOX_FILTERS.map((f) => (
                    <button
                      key={f.id}
                      type="button"
                      onClick={() => setInboxFilter(f.id)}
                      className={`min-h-[32px] px-2.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                        inboxFilter === f.id
                          ? "bg-white text-slate-900 shadow-xs dark:bg-slate-950 dark:text-white"
                          : "text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100"
                      }`}
                    >
                      {f.label}
                    </button>
                  ))}
                </div>
              </div>

              {smartInbox.length === 0 ? (
                <div className="p-8 text-center text-sm text-slate-500 dark:text-slate-400">
                  No messages in this category.
                </div>
              ) : (
                <div className="divide-y divide-slate-200 dark:divide-slate-800">
                  {smartInbox.map((row) => {
                    const s = getVerdictStyles(row.verdict);
                    const blocked = normalizedBlocked.has(row.sender.trim().toLowerCase());
                    return (
                      <button
                        key={row.id}
                        type="button"
                        onClick={() => {
                          if ("fullResult" in row && row.fullResult) {
                            setChannel(row.fullResult.channel);
                            setSender(row.fullResult.sender);
                            setMessage(row.fullResult.message);
                            setResult(row.fullResult);
                          } else if ("preset" in row && row.preset) {
                            handlePreset(row.preset);
                          }
                        }}
                        className="w-full px-4 sm:px-5 py-3.5 text-left hover:bg-slate-50 dark:hover:bg-slate-800/50 transition-colors flex items-start gap-3.5 cursor-pointer"
                      >
                        <span className={`shrink-0 mt-0.5 ${s.textClass}`}>
                          <VerdictIcon verdict={row.verdict} className="w-5 h-5" />
                        </span>
                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-baseline justify-between gap-x-2 gap-y-0.5">
                            <span className="font-mono text-sm font-semibold text-slate-900 dark:text-slate-100 truncate">
                              {row.sender}
                            </span>
                            <span className={`font-mono text-xs font-semibold tabular-nums shrink-0 ${s.textClass}`}>
                              {s.shortLabel} · {row.riskScore}/100
                            </span>
                          </div>
                          <div className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                            {row.channel} · {row.label}
                            {blocked ? " · Blocked" : ""}
                            {row.isSample ? " · Sample" : " · Scanned"}
                          </div>
                          <p className="mt-1 text-xs sm:text-sm text-slate-600 dark:text-slate-300 line-clamp-2 leading-relaxed">
                            {row.message}
                          </p>
                        </div>
                      </button>
                    );
                  })}
                </div>
              )}
            </section>
          )}
        </div>
      </div>
    </div>
  );
}
