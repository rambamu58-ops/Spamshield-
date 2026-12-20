import { useState } from "react";
import { Download, Smartphone, X } from "lucide-react";
import { usePWAInstall } from "../hooks/usePWAInstall";

interface PWAInstallButtonProps {
  compact?: boolean;
}

export function PWAInstallButton({ compact = false }: PWAInstallButtonProps) {
  const { isInstallable, isInstalled, isIOS, install } = usePWAInstall();
  const [showGuide, setShowGuide] = useState(false);

  if (isInstalled) {
    return null;
  }

  const handleClick = async () => {
    if (isInstallable) {
      await install();
      return;
    }
    setShowGuide(true);
  };

  return (
    <>
      <button
        type="button"
        onClick={handleClick}
        className={`inline-flex items-center justify-center gap-2 font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
          compact
            ? "min-h-[42px] px-4 text-xs text-white bg-slate-900 hover:bg-slate-800 dark:bg-slate-100 dark:text-slate-950 dark:hover:bg-white rounded-xl"
            : "min-h-[44px] px-5 text-sm text-white bg-slate-900 hover:bg-slate-800 dark:bg-slate-100 dark:text-slate-950 dark:hover:bg-white rounded-xl"
        }`}
      >
        <Download className="w-4 h-4 shrink-0" aria-hidden="true" />
        {isInstallable ? "Install app" : isIOS ? "Install on iPhone" : "Install app"}
      </button>

      {showGuide ? (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="install-guide-title"
          className="fixed inset-0 z-50 bg-slate-950/60 backdrop-blur-xs flex items-center justify-center p-4"
          onClick={() => setShowGuide(false)}
        >
          <div
            className="w-full max-w-md bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl p-6 space-y-4 shadow-xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-center gap-2.5">
                <Smartphone className="w-5 h-5 text-slate-700 dark:text-slate-300" aria-hidden="true" />
                <h2
                  id="install-guide-title"
                  className="text-base font-semibold text-slate-900 dark:text-white"
                >
                  Install SpamShield AI as an app
                </h2>
              </div>
              <button
                type="button"
                onClick={() => setShowGuide(false)}
                aria-label="Close install instructions"
                className="min-h-[36px] min-w-[36px] inline-flex items-center justify-center rounded-lg text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-white cursor-pointer"
              >
                <X className="w-4 h-4" aria-hidden="true" />
              </button>
            </div>

            {isIOS ? (
              <ol className="space-y-2.5 text-sm text-slate-700 dark:text-slate-300 leading-relaxed">
                <li>01. Open this published website link in Safari on iPhone or iPad.</li>
                <li>02. Tap the <strong>Share</strong> button at the bottom toolbar.</li>
                <li>03. Scroll down and tap <strong>Add to Home Screen</strong>.</li>
                <li>04. Tap <strong>Add</strong> — it will open like a standalone phone app.</li>
              </ol>
            ) : (
              <div className="space-y-3 text-sm text-slate-700 dark:text-slate-300 leading-relaxed">
                <p>
                  First open the published SpamShield AI website directly in Chrome or Edge (not inside an embedded preview frame).
                </p>
                <ol className="space-y-2">
                  <li><strong>Android (Chrome):</strong> Tap the <strong>⋮</strong> menu → <strong>Install app</strong> or <strong>Add to Home screen</strong>.</li>
                  <li><strong>Laptop (Chrome / Edge):</strong> Click the <strong>Install</strong> icon inside the right side of the address bar.</li>
                </ol>
              </div>
            )}

            <button
              type="button"
              onClick={() => setShowGuide(false)}
              className="w-full h-11 text-sm font-semibold text-white bg-slate-900 hover:bg-slate-800 dark:bg-slate-100 dark:text-slate-950 dark:hover:bg-white rounded-xl transition-colors cursor-pointer"
            >
              Got it
            </button>
          </div>
        </div>
      ) : null}
    </>
  );
}
