import { AlertTriangle, CheckCircle2, ShieldAlert } from "lucide-react";
import type { Verdict } from "../types";

export function VerdictIcon({ verdict, className = "w-6 h-6" }: { verdict: Verdict; className?: string }) {
  if (verdict === "phishing") {
    return <ShieldAlert className={className} aria-hidden="true" />;
  }
  if (verdict === "spam") {
    return <AlertTriangle className={className} aria-hidden="true" />;
  }
  return <CheckCircle2 className={className} aria-hidden="true" />;
}

export function RiskScoreRing({ score, verdict }: { score: number; verdict: Verdict }) {
  const clamped = Math.max(0, Math.min(100, Math.round(score)));
  const radius = 34;
  const circumference = 2 * Math.PI * radius;
  const strokeDashoffset = circumference - (clamped / 100) * circumference;

  const strokeColor =
    verdict === "phishing"
      ? "stroke-red-600 dark:stroke-red-500"
      : verdict === "spam"
      ? "stroke-orange-500 dark:stroke-orange-400"
      : "stroke-emerald-600 dark:stroke-emerald-500";

  const textColor =
    verdict === "phishing"
      ? "text-red-700 dark:text-red-400"
      : verdict === "spam"
      ? "text-orange-700 dark:text-orange-400"
      : "text-emerald-700 dark:text-emerald-400";

  return (
    <div className="relative w-22 h-22 shrink-0 flex items-center justify-center" aria-label={`Risk score ${clamped} out of 100`}>
      <svg className="w-22 h-22 -rotate-90" viewBox="0 0 84 84">
        <circle
          cx="42"
          cy="42"
          r={radius}
          fill="none"
          strokeWidth="6"
          className="stroke-slate-200 dark:stroke-slate-800"
        />
        <circle
          cx="42"
          cy="42"
          r={radius}
          fill="none"
          strokeWidth="6"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={strokeDashoffset}
          className={`${strokeColor} transition-all duration-500`}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className={`font-mono text-2xl font-bold leading-none tabular-nums ${textColor}`}>
          {clamped}
        </span>
        <span className="text-[10px] font-medium text-slate-500 dark:text-slate-400 mt-0.5 tabular-nums">
          / 100
        </span>
      </div>
    </div>
  );
}
