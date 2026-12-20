import { X } from "lucide-react";
import { getVerdictStyles } from "../lib/analyzer";
import type { IncomingAlert } from "../types";
import { VerdictIcon } from "./VerdictVisuals";

interface AlertToastProps {
  alert: IncomingAlert | null;
  onDismiss: () => void;
  onReview: (alert: IncomingAlert) => void;
}

export function AlertToast({ alert, onDismiss, onReview }: AlertToastProps) {
  if (!alert) return null;

  const s = getVerdictStyles(alert.verdict);

  return (
    <div
      role="alert"
      aria-live="assertive"
      className="fixed top-16 left-1/2 -translate-x-1/2 z-50 w-[calc(100%-2rem)] max-w-lg"
    >
      <div
        className={`rounded-2xl border ${s.borderClass} bg-white dark:bg-slate-900 shadow-lg overflow-hidden`}
      >
        <div className={`px-4 py-3 ${s.subtleBg} flex items-start gap-3`}>
          <span className={`shrink-0 mt-0.5 ${s.textClass}`}>
            <VerdictIcon verdict={alert.verdict} className="w-5 h-5" />
          </span>

          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
              <span className={`text-sm font-bold ${s.textClass}`}>
                {alert.callerTag ? `${alert.callerTag} · ` : ""}
                {alert.title}
              </span>
              <span className="font-mono text-xs font-semibold text-slate-600 dark:text-slate-300 tabular-nums">
                {alert.riskScore}/100
              </span>
            </div>
            <div className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              {alert.channel}
              {alert.sender ? ` · ${alert.sender}` : ""}
            </div>

            {alert.reasons.length > 0 ? (
              <p className="mt-1 text-xs text-slate-700 dark:text-slate-200 leading-relaxed">
                {alert.reasons[0]}
              </p>
            ) : (
              <p className="mt-1 text-xs text-slate-700 dark:text-slate-200 line-clamp-2">
                {alert.message}
              </p>
            )}
            {alert.learnedNote && alert.reasons[0] !== alert.learnedNote ? (
              <p className="mt-1 text-[11px] font-medium text-slate-600 dark:text-slate-300">
                {alert.learnedNote}
              </p>
            ) : null}

            <div className="mt-2.5 flex items-center gap-3">
              <button
                type="button"
                onClick={() => onReview(alert)}
                className="text-xs font-semibold text-slate-900 dark:text-white underline underline-offset-2 hover:opacity-80 cursor-pointer"
              >
                Open full scan
              </button>
              <button
                type="button"
                onClick={onDismiss}
                className="text-xs font-medium text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white cursor-pointer"
              >
                Dismiss
              </button>
            </div>
          </div>

          <button
            type="button"
            onClick={onDismiss}
            aria-label="Close alert"
            className="min-h-[36px] min-w-[36px] -mr-1.5 -mt-1 inline-flex items-center justify-center rounded-lg text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-white cursor-pointer shrink-0"
          >
            <X className="w-4 h-4" aria-hidden="true" />
          </button>
        </div>
      </div>
    </div>
  );
}
