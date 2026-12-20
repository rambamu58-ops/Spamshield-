import { useState } from "react";
import { Check, Link2, Share2 } from "lucide-react";

interface ShareLinkButtonProps {
  compact?: boolean;
  label?: string;
}

export function ShareLinkButton({ compact = false, label = "Share link" }: ShareLinkButtonProps) {
  const [copied, setCopied] = useState(false);

  const appUrl =
    typeof window !== "undefined" ? `${window.location.origin}${window.location.pathname}` : "";

  const handleShareOrCopy = async () => {
    const url =
      typeof window !== "undefined"
        ? `${window.location.origin}${window.location.pathname}`
        : "";
    if (!url) return;

    if (typeof navigator !== "undefined" && typeof navigator.share === "function") {
      try {
        await navigator.share({
          title: "SpamShield AI",
          text: "Check suspicious SMS, WhatsApp, and email messages for phishing and spam.",
          url,
        });
        return;
      } catch (err) {
        // User canceled share sheet or share unavailable; fall back to copy below only if not abort
        if (err instanceof DOMException && err.name === "AbortError") {
          return;
        }
      }
    }

    try {
      await navigator.clipboard.writeText(url);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2000);
    } catch {
      setCopied(false);
    }
  };

  return (
    <button
      type="button"
      onClick={handleShareOrCopy}
      title={appUrl ? `Copy or share ${appUrl}` : "Share website link"}
      className={`inline-flex items-center justify-center gap-2 font-semibold text-slate-800 dark:text-slate-100 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
        compact
          ? "min-h-[42px] px-4 text-xs rounded-xl"
          : "min-h-[44px] px-5 text-sm rounded-xl"
      }`}
    >
      {copied ? (
        <>
          <Check className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0" aria-hidden="true" />
          Link copied
        </>
      ) : typeof navigator !== "undefined" && typeof navigator.share === "function" ? (
        <>
          <Share2 className="w-4 h-4 shrink-0" aria-hidden="true" />
          {label}
        </>
      ) : (
        <>
          <Link2 className="w-4 h-4 shrink-0" aria-hidden="true" />
          Copy link
        </>
      )}
    </button>
  );
}
