import { useEffect, useRef, useState } from "react";
import { AlertToast } from "./components/AlertToast";
import { Header } from "./components/Header";
import { HistoryView } from "./components/HistoryView";
import { LinkChecker } from "./components/LinkChecker";
import { LiveGuard } from "./components/LiveGuard";
import { MessageScanner } from "./components/MessageScanner";
import { OfflineIndicator } from "./components/OfflineIndicator";
import { SafetyGuide } from "./components/SafetyGuide";
import { DEFAULT_ALERT_SETTINGS, instantHeuristicScan, triggerAlertEffects } from "./lib/alerts";
import { inferCallerTagFromResult, recordLearnedMessage } from "./lib/learner";
import type {
  ActiveTab,
  AlertSettings,
  BlockedSender,
  CallerTag,
  HistoryItem,
  IncomingAlert,
  LinkAiInsight,
  MessageChannel,
  MessageScanResult,
  UrlAnalysis,
} from "./types";

const HISTORY_STORAGE_KEY = "spamshield_history_v1";
const THEME_STORAGE_KEY = "spamshield_theme";
const ALERTS_STORAGE_KEY = "spamshield_alerts_v1";
const BLOCKED_STORAGE_KEY = "spamshield_blocked_v1";

function loadHistory(): HistoryItem[] {
  try {
    const raw = localStorage.getItem(HISTORY_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.slice(0, 50) : [];
  } catch {
    return [];
  }
}

function loadAlertSettings(): AlertSettings {
  try {
    const raw = localStorage.getItem(ALERTS_STORAGE_KEY);
    if (!raw) return DEFAULT_ALERT_SETTINGS;
    return { ...DEFAULT_ALERT_SETTINGS, ...JSON.parse(raw) };
  } catch {
    return DEFAULT_ALERT_SETTINGS;
  }
}

function loadBlockedSenders(): BlockedSender[] {
  try {
    const raw = localStorage.getItem(BLOCKED_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export default function App() {
  const [activeTab, setActiveTab] = useState<ActiveTab>("scanner");
  const [isDark, setIsDark] = useState<boolean>(() => {
    if (typeof document === "undefined") return false;
    return document.documentElement.classList.contains("dark");
  });
  const [history, setHistory] = useState<HistoryItem[]>(() => loadHistory());
  const [blockedSenders, setBlockedSenders] = useState<BlockedSender[]>(() => loadBlockedSenders());
  const [alertSettings, setAlertSettings] = useState<AlertSettings>(() => loadAlertSettings());
  const [activeAlert, setActiveAlert] = useState<IncomingAlert | null>(null);
  const dismissTimer = useRef<number | null>(null);

  const [prefillLink, setPrefillLink] = useState<string>("");
  const [linkCheckerKey, setLinkCheckerKey] = useState<number>(0);
  const [activeMessageResult, setActiveMessageResult] = useState<MessageScanResult | null>(null);
  const [prefillMessage, setPrefillMessage] = useState<{
    channel: MessageChannel;
    sender: string;
    message: string;
  } | null>(null);
  const [scannerKey, setScannerKey] = useState<number>(0);

  useEffect(() => {
    try {
      localStorage.setItem(HISTORY_STORAGE_KEY, JSON.stringify(history));
    } catch {
      // Ignore storage quota errors
    }
  }, [history]);

  useEffect(() => {
    try {
      localStorage.setItem(BLOCKED_STORAGE_KEY, JSON.stringify(blockedSenders));
    } catch {
      // Ignore storage quota errors
    }
  }, [blockedSenders]);

  useEffect(() => {
    try {
      localStorage.setItem(ALERTS_STORAGE_KEY, JSON.stringify(alertSettings));
    } catch {
      // Ignore storage errors
    }
  }, [alertSettings]);

  const lastAutoCheckedTextRef = useRef<string>("");

  // Permission-gated clipboard auto-check when the user copies a message and opens/returns to the app
  useEffect(() => {
    if (!alertSettings.messageReadPermission || !alertSettings.autoReadClipboardOnFocus) {
      return;
    }

    const checkClipboard = async () => {
      if (document.visibilityState !== "visible") return;
      if (typeof navigator === "undefined" || !navigator.clipboard?.readText) return;
      try {
        const text = (await navigator.clipboard.readText()).trim();
        if (text.length < 8 || text.length > 4000) return;
        if (text === lastAutoCheckedTextRef.current) return;
        lastAutoCheckedTextRef.current = text;

        const alert = instantHeuristicScan(text, "SMS", "", alertSettings.language);
        handleTriggerAlert(alert);
      } catch {
        // Browser may block clipboard read when focus isn't active or permission is denied
      }
    };

    const onFocus = () => {
      void checkClipboard();
    };
    const onVisibility = () => {
      if (document.visibilityState === "visible") {
        void checkClipboard();
      }
    };

    window.addEventListener("focus", onFocus);
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      window.removeEventListener("focus", onFocus);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [alertSettings.messageReadPermission, alertSettings.autoReadClipboardOnFocus, alertSettings.language]);

  const handleAddBlockedSender = (sender: string, note: string) => {
    const clean = sender.trim();
    if (!clean) return;
    setBlockedSenders((prev) => {
      if (prev.some((b) => b.sender.toLowerCase() === clean.toLowerCase())) return prev;
      return [
        {
          id: `blk_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
          sender: clean,
          note: note || "Reported spam/phishing",
          blockedAt: new Date().toISOString(),
        },
        ...prev,
      ];
    });
  };

  const handleRemoveBlockedSender = (id: string) => {
    setBlockedSenders((prev) => prev.filter((b) => b.id !== id));
  };

  const handleToggleBlockSender = (sender: string, note: string) => {
    const clean = sender.trim();
    if (!clean) return;
    const existing = blockedSenders.find((b) => b.sender.toLowerCase() === clean.toLowerCase());
    if (existing) {
      handleRemoveBlockedSender(existing.id);
    } else {
      handleAddBlockedSender(clean, note);
    }
  };

  const handleTriggerAlert = (alert: IncomingAlert) => {
    setActiveAlert(alert);
    triggerAlertEffects(alert, alertSettings);
    if (dismissTimer.current) {
      window.clearTimeout(dismissTimer.current);
    }
    dismissTimer.current = window.setTimeout(() => {
      setActiveAlert(null);
    }, 6500);
  };

  const handleReviewAlert = (alert: IncomingAlert) => {
    setActiveAlert(null);
    if (dismissTimer.current) {
      window.clearTimeout(dismissTimer.current);
    }
    setActiveMessageResult(null);
    setPrefillMessage({
      channel: alert.channel,
      sender: alert.sender || "",
      message: alert.message,
    });
    setScannerKey((k) => k + 1);
    setActiveTab("scanner");
    window.scrollTo({ top: 0, behavior: "smooth" });
  };

  const handleToggleTheme = () => {
    setIsDark((prev) => {
      const next = !prev;
      if (next) {
        document.documentElement.classList.add("dark");
      } else {
        document.documentElement.classList.remove("dark");
      }
      try {
        localStorage.setItem(THEME_STORAGE_KEY, next ? "dark" : "light");
      } catch {
        // Ignore storage errors
      }
      return next;
    });
  };

  const handleSaveMessageResult = (result: MessageScanResult) => {
    setActiveMessageResult(result);
    const inferredTag = inferCallerTagFromResult(result);
    recordLearnedMessage(result.sender, result.message, inferredTag, false);
    const entry: HistoryItem = {
      id: `msg_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
      type: "message",
      title: result.scamCategory || "Message scan",
      preview: result.message.slice(0, 120),
      verdict: result.verdict,
      riskScore: result.riskScore,
      channel: result.channel,
      createdAt: result.scannedAt,
      messageResult: result,
    };
    setHistory((prev) => [entry, ...prev].slice(0, 50));
  };

  const handleTeachCategory = (sender: string, message: string, tag: CallerTag) => {
    recordLearnedMessage(sender, message, tag, true);
  };

  const handleSaveLinkHistory = (input: string, urls: UrlAnalysis[], aiInsight?: LinkAiInsight) => {
    const highest = urls.reduce((m, c) => (c.riskScore > m.riskScore ? c : m), urls[0]);
    const entry: HistoryItem = {
      id: `lnk_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
      type: "link",
      title: highest?.spoofedBrand
        ? `${highest.spoofedBrand} impersonation check`
        : highest?.hostname || "Link check",
      preview: input.slice(0, 120),
      verdict: aiInsight?.verdict ?? highest?.verdict ?? "safe",
      riskScore: aiInsight
        ? Math.max(aiInsight.riskScore, highest?.riskScore ?? 0)
        : highest?.riskScore ?? 0,
      createdAt: new Date().toISOString(),
      linkResult: { input, urls, aiInsight },
    };
    setHistory((prev) => [entry, ...prev].slice(0, 50));
  };

  const handleInspectLink = (url: string) => {
    setPrefillLink(url);
    setLinkCheckerKey((k) => k + 1);
    setActiveTab("links");
    window.scrollTo({ top: 0, behavior: "smooth" });
  };

  const handleOpenHistoryItem = (item: HistoryItem) => {
    if (item.type === "message" && item.messageResult) {
      setPrefillMessage(null);
      setActiveMessageResult(item.messageResult);
      setScannerKey((k) => k + 1);
      setActiveTab("scanner");
      window.scrollTo({ top: 0, behavior: "smooth" });
      return;
    }
    if (item.type === "link" && item.linkResult) {
      setPrefillLink(item.linkResult.input);
      setLinkCheckerKey((k) => k + 1);
      setActiveTab("links");
      window.scrollTo({ top: 0, behavior: "smooth" });
    }
  };

  const handleDeleteHistoryItem = (id: string) => {
    setHistory((prev) => prev.filter((item) => item.id !== id));
  };

  const handleClearHistory = () => {
    setHistory([]);
  };

  return (
    <div className="min-h-screen flex flex-col bg-slate-50 text-slate-900 dark:bg-slate-950 dark:text-slate-100 transition-colors duration-150">
      <Header
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        isDark={isDark}
        onToggleTheme={handleToggleTheme}
        historyCount={history.length}
      />

      <AlertToast
        alert={activeAlert}
        onDismiss={() => setActiveAlert(null)}
        onReview={handleReviewAlert}
      />

      <main className="flex-1 w-full max-w-6xl mx-auto px-4 sm:px-6 pt-7 sm:pt-10 pb-24 md:pb-14">
        {activeTab === "scanner" ? (
          <MessageScanner
            key={scannerKey}
            onSaveResult={handleSaveMessageResult}
            onInspectLink={handleInspectLink}
            onOpenAlerts={() => setActiveTab("alerts")}
            initialResult={activeMessageResult}
            prefillMessage={prefillMessage}
            alertSettings={alertSettings}
            onUpdateAlertSettings={setAlertSettings}
            onTriggerAlert={handleTriggerAlert}
            onTeachCategory={handleTeachCategory}
            history={history}
            blockedSenders={blockedSenders}
            onToggleBlockSender={handleToggleBlockSender}
          />
        ) : null}

        {activeTab === "links" ? (
          <LinkChecker
            key={linkCheckerKey}
            prefillUrl={prefillLink}
            onSaveLinkHistory={handleSaveLinkHistory}
            alertSettings={alertSettings}
            onTriggerAlert={handleTriggerAlert}
          />
        ) : null}

        {activeTab === "alerts" ? (
          <LiveGuard
            settings={alertSettings}
            onUpdateSettings={setAlertSettings}
            onTriggerAlert={handleTriggerAlert}
          />
        ) : null}

        {activeTab === "history" ? (
          <HistoryView
            items={history}
            blockedSenders={blockedSenders}
            onOpenItem={handleOpenHistoryItem}
            onDeleteItem={handleDeleteHistoryItem}
            onClearAll={handleClearHistory}
            onAddBlockedSender={handleAddBlockedSender}
            onRemoveBlockedSender={handleRemoveBlockedSender}
            onGoToScanner={() => setActiveTab("scanner")}
          />
        ) : null}

        {activeTab === "guide" ? <SafetyGuide /> : null}
      </main>

      <footer className="hidden md:block border-t border-slate-200 dark:border-slate-800 py-5">
        <div className="max-w-6xl mx-auto px-6 flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
          <span>SpamShield AI · Daily-use phishing & spam protection project for India</span>
          <span>Fraud helpline: 1930 · cybercrime.gov.in · Sanchar Saathi Chakshu</span>
        </div>
      </footer>
      <OfflineIndicator />
    </div>
  );
}
