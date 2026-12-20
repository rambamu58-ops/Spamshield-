import { useMemo, useState } from "react";
import { Ban, ChevronRight, Plus, Search, Trash2 } from "lucide-react";
import { getVerdictStyles } from "../lib/analyzer";
import type { BlockedSender, HistoryItem, Verdict } from "../types";
import { VerdictIcon } from "./VerdictVisuals";

interface HistoryViewProps {
  items: HistoryItem[];
  blockedSenders: BlockedSender[];
  onOpenItem: (item: HistoryItem) => void;
  onDeleteItem: (id: string) => void;
  onClearAll: () => void;
  onAddBlockedSender: (sender: string, note: string) => void;
  onRemoveBlockedSender: (id: string) => void;
  onGoToScanner: () => void;
}

const FILTERS: Array<{ id: "all" | Verdict; label: string }> = [
  { id: "all", label: "All" },
  { id: "phishing", label: "Phishing" },
  { id: "spam", label: "Spam" },
  { id: "safe", label: "Safe" },
];

export function HistoryView({
  items,
  blockedSenders,
  onOpenItem,
  onDeleteItem,
  onClearAll,
  onAddBlockedSender,
  onRemoveBlockedSender,
  onGoToScanner,
}: HistoryViewProps) {
  const [subTab, setSubTab] = useState<"history" | "blocked">("history");
  const [filter, setFilter] = useState<"all" | Verdict>("all");
  const [query, setQuery] = useState("");
  const [newSender, setNewSender] = useState("");
  const [newNote, setNewNote] = useState("");

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return items.filter((item) => {
      if (filter !== "all" && item.verdict !== filter) return false;
      if (!q) return true;
      return (
        item.title.toLowerCase().includes(q) ||
        item.preview.toLowerCase().includes(q) ||
        (item.channel?.toLowerCase().includes(q) ?? false)
      );
    });
  }, [items, filter, query]);

  const formatDate = (iso: string) => {
    try {
      return new Date(iso).toLocaleString("en-IN", {
        day: "numeric",
        month: "short",
        hour: "numeric",
        minute: "2-digit",
      });
    } catch {
      return iso;
    }
  };

  const handleAddBlocked = (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = newSender.trim();
    if (!cleaned) return;
    onAddBlockedSender(cleaned, newNote.trim() || "Manually blocked");
    setNewSender("");
    setNewNote("");
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-3xl sm:text-4xl font-bold tracking-tight text-slate-900 dark:text-white">
            {subTab === "history" ? "Scan history" : "Blocked senders"}
          </h1>
          <p className="mt-2 text-sm sm:text-base text-slate-600 dark:text-slate-400">
            Saved privately on this device. Blocked senders trigger an instant red alert if pasted or scanned again.
          </p>
        </div>

        <div className="inline-flex items-center gap-1 p-1 bg-slate-200/70 dark:bg-slate-800 rounded-lg self-start sm:self-auto shrink-0">
          <button
            type="button"
            onClick={() => setSubTab("history")}
            className={`min-h-[34px] px-3 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              subTab === "history"
                ? "bg-white text-slate-900 shadow-xs dark:bg-slate-950 dark:text-white"
                : "text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100"
            }`}
          >
            History ({items.length})
          </button>
          <button
            type="button"
            onClick={() => setSubTab("blocked")}
            className={`min-h-[34px] px-3 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              subTab === "blocked"
                ? "bg-white text-slate-900 shadow-xs dark:bg-slate-950 dark:text-white"
                : "text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100"
            }`}
          >
            Blocked ({blockedSenders.length})
          </button>
        </div>
      </div>

      {subTab === "blocked" ? (
        <div className="space-y-6">
          <form
            onSubmit={handleAddBlocked}
            className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl p-5 flex flex-col sm:flex-row gap-3"
          >
            <input
              type="text"
              value={newSender}
              onChange={(e) => setNewSender(e.target.value)}
              placeholder="Phone number, SMS ID, or email (e.g. +91 81004 92318)"
              className="flex-1 h-11 px-3.5 text-sm font-mono bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-200 dark:border-slate-800 rounded-xl placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-slate-900 dark:focus:ring-slate-400"
            />
            <input
              type="text"
              value={newNote}
              onChange={(e) => setNewNote(e.target.value)}
              placeholder="Reason (optional, e.g. Fake KYC)"
              className="sm:w-56 h-11 px-3.5 text-sm bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-200 dark:border-slate-800 rounded-xl placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-slate-900 dark:focus:ring-slate-400"
            />
            <button
              type="submit"
              disabled={!newSender.trim()}
              className="h-11 px-5 inline-flex items-center justify-center gap-1.5 text-xs font-semibold text-white bg-slate-900 hover:bg-slate-800 disabled:bg-slate-300 dark:bg-slate-100 dark:text-slate-950 dark:hover:bg-white dark:disabled:bg-slate-800 dark:disabled:text-slate-500 rounded-xl transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:cursor-not-allowed"
            >
              <Plus className="w-4 h-4" aria-hidden="true" />
              Add sender
            </button>
          </form>

          {blockedSenders.length === 0 ? (
            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl p-8 sm:p-10 text-center">
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                No blocked senders yet
              </h2>
              <p className="mt-1.5 text-sm text-slate-500 dark:text-slate-400 max-w-md mx-auto">
                Tap Block sender on any phishing or spam scan result, or add a known scam number above.
              </p>
            </div>
          ) : (
            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl divide-y divide-slate-200 dark:divide-slate-800 overflow-hidden">
              {blockedSenders.map((entry) => (
                <div
                  key={entry.id}
                  className="px-4 sm:px-5 py-3.5 flex items-center justify-between gap-4"
                >
                  <div className="flex items-center gap-3 min-w-0">
                    <Ban className="w-5 h-5 text-red-600 dark:text-red-400 shrink-0" aria-hidden="true" />
                    <div className="min-w-0">
                      <div className="font-mono text-sm font-semibold text-slate-900 dark:text-slate-100 truncate">
                        {entry.sender}
                      </div>
                      <p className="text-xs text-slate-500 dark:text-slate-400 truncate mt-0.5">
                        {entry.note} · Added {formatDate(entry.blockedAt)}
                      </p>
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => onRemoveBlockedSender(entry.id)}
                    className="min-h-[38px] px-3 text-xs font-medium text-slate-600 hover:text-red-700 dark:text-slate-400 dark:hover:text-red-400 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    Unblock
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>
      ) : items.length === 0 ? (
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl p-8 sm:p-12 text-center">
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
            No scans saved yet
          </h2>
          <p className="mt-1.5 text-sm text-slate-500 dark:text-slate-400 max-w-md mx-auto">
            Once you check a suspicious SMS, WhatsApp forward, email, or link, your results will appear here for quick reference.
          </p>
          <button
            type="button"
            onClick={onGoToScanner}
            className="mt-5 h-11 px-5 inline-flex items-center justify-center text-sm font-semibold text-white bg-slate-900 hover:bg-slate-800 dark:bg-slate-100 dark:text-slate-950 dark:hover:bg-white rounded-xl transition-colors cursor-pointer"
          >
            Scan first message
          </button>
        </div>
      ) : (
        <>
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="relative flex-1 max-w-md">
              <Search
                className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none"
                aria-hidden="true"
              />
              <label htmlFor="history-search" className="sr-only">
                Search scan history
              </label>
              <input
                id="history-search"
                type="search"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search sender, message, or link..."
                className="w-full h-10 pl-10 pr-3.5 text-sm bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 border border-slate-200 dark:border-slate-800 rounded-xl focus:outline-none focus:ring-2 focus:ring-slate-900 dark:focus:ring-slate-400"
              />
            </div>

            <div className="flex flex-wrap items-center gap-3">
              <div className="inline-flex items-center gap-1 p-1 bg-slate-200/70 dark:bg-slate-800 rounded-lg">
                {FILTERS.map((f) => (
                  <button
                    key={f.id}
                    type="button"
                    onClick={() => setFilter(f.id)}
                    className={`min-h-[32px] px-3 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                      filter === f.id
                        ? "bg-white text-slate-900 shadow-xs dark:bg-slate-950 dark:text-white"
                        : "text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100"
                    }`}
                  >
                    {f.label}
                  </button>
                ))}
              </div>
              <button
                type="button"
                onClick={onClearAll}
                className="inline-flex items-center gap-1.5 min-h-[38px] px-3 text-xs font-medium text-red-700 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/40 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                Clear all
              </button>
            </div>
          </div>

          {filtered.length === 0 ? (
            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl p-8 text-center text-sm text-slate-500 dark:text-slate-400">
              No saved scans match your filter.
            </div>
          ) : (
            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl divide-y divide-slate-200 dark:divide-slate-800 overflow-hidden">
              {filtered.map((item) => {
                const s = getVerdictStyles(item.verdict);
                return (
                  <div
                    key={item.id}
                    className="flex items-center gap-2 px-4 sm:px-5 py-3.5 hover:bg-slate-50 dark:hover:bg-slate-800/50 transition-colors"
                  >
                    <button
                      type="button"
                      onClick={() => onOpenItem(item)}
                      className="flex-1 min-w-0 flex items-center gap-3.5 text-left cursor-pointer"
                    >
                      <span className={`shrink-0 ${s.textClass}`}>
                        <VerdictIcon verdict={item.verdict} className="w-5 h-5" />
                      </span>
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
                          <span className="text-sm font-semibold text-slate-900 dark:text-slate-100 truncate">
                            {item.title}
                          </span>
                          <span className={`text-xs font-medium ${s.textClass}`}>
                            {s.shortLabel}
                          </span>
                          <span className="font-mono text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                            {item.riskScore}/100
                          </span>
                        </div>
                        <p className="text-xs text-slate-500 dark:text-slate-400 truncate mt-0.5">
                          {item.type === "link" ? "Link check" : item.channel || "Message"} ·{" "}
                          {formatDate(item.createdAt)} · {item.preview}
                        </p>
                      </div>
                      <ChevronRight className="w-4 h-4 text-slate-400 shrink-0" aria-hidden="true" />
                    </button>

                    <button
                      type="button"
                      onClick={() => onDeleteItem(item.id)}
                      aria-label={`Delete ${item.title}`}
                      className="min-h-[40px] min-w-[40px] inline-flex items-center justify-center text-slate-400 hover:text-red-600 dark:hover:text-red-400 rounded-lg transition-colors cursor-pointer shrink-0"
                    >
                      <Trash2 className="w-4 h-4" aria-hidden="true" />
                    </button>
                  </div>
                );
              })}
            </div>
          )}
        </>
      )}
    </div>
  );
}
