import type { CallerTag, MessageScanResult } from "../types";

const LEARNER_STORAGE_KEY = "spamshield_learned_v1";

export const ALL_CALLER_TAGS: CallerTag[] = [
  "Company / Bank",
  "Promotion",
  "Spam",
  "Scam / Phishing",
  "Safe",
];

const STOP_WORDS = new Set([
  "the", "and", "for", "are", "but", "not", "you", "all", "can", "had", "her",
  "was", "one", "our", "out", "day", "get", "has", "him", "his", "how", "man",
  "new", "now", "old", "see", "two", "way", "who", "did", "its", "let", "put",
  "say", "she", "too", "use", "your", "with", "from", "have", "this", "that",
  "will", "been", "into", "more", "some", "them", "then", "they", "were", "what",
  "when", "just", "only", "very", "dear", "hello", "please", "thank", "thanks",
  "hai", "hain", "aap", "aapka", "aapki", "aapke", "karo", "kare", "karein",
  "mein", "par", "nahi", "aur", "yeh", "woh", "kya", "hoga", "hogi", "raha",
  "rahi", "gaya", "gayi", "liye", "wala", "wali", "bhi", "toh", "koi", "kuch",
  "http", "https", "www", "com", "sms", "msg", "rs", "inr",
]);

interface SenderRecord {
  sender: string;
  counts: Partial<Record<CallerTag, number>>;
  lastSeen: string;
}

interface LearnerState {
  version: 1;
  totalMessages: number;
  userCorrections: number;
  categoryCounts: Record<CallerTag, number>;
  tokenCounts: Partial<Record<string, Partial<Record<CallerTag, number>>>>;
  senders: Record<string, SenderRecord>;
}

export interface LearnedPrediction {
  tag: CallerTag;
  confidence: number; // 0-100
  senderHits: number;
  matchedWords: string[];
  totalLearned: number;
  reason: string;
}

export interface LearnerStats {
  totalMessages: number;
  totalSenders: number;
  userCorrections: number;
  categoryCounts: Record<CallerTag, number>;
}

function emptyState(): LearnerState {
  return {
    version: 1,
    totalMessages: 0,
    userCorrections: 0,
    categoryCounts: {
      "Company / Bank": 0,
      Promotion: 0,
      Spam: 0,
      "Scam / Phishing": 0,
      Safe: 0,
    },
    tokenCounts: {},
    senders: {},
  };
}

function loadState(): LearnerState {
  if (typeof window === "undefined") return emptyState();
  try {
    const raw = localStorage.getItem(LEARNER_STORAGE_KEY);
    if (!raw) return emptyState();
    const parsed = JSON.parse(raw) as Partial<LearnerState>;
    if (!parsed || parsed.version !== 1) return emptyState();
    return {
      ...emptyState(),
      ...parsed,
      categoryCounts: {
        ...emptyState().categoryCounts,
        ...(parsed.categoryCounts || {}),
      },
      tokenCounts: parsed.tokenCounts || {},
      senders: parsed.senders || {},
    };
  } catch {
    return emptyState();
  }
}

function saveState(state: LearnerState): void {
  if (typeof window === "undefined") return;
  try {
    localStorage.setItem(LEARNER_STORAGE_KEY, JSON.stringify(state));
  } catch {
    // Ignore storage quota errors
  }
}

function normalizeSender(sender: string): string {
  return sender.trim().toLowerCase().replace(/\s+/g, " ");
}

function extractTokens(text: string): string[] {
  const withoutUrls = text.toLowerCase().replace(/https?:\/\/\S+/g, " ");
  const matches = withoutUrls.match(/[a-z0-9]{3,20}/g) || [];
  const filtered = matches.filter((w) => !STOP_WORDS.has(w) && !/^\d+$/.test(w));
  return Array.from(new Set(filtered)).slice(0, 28);
}

export function inferCallerTagFromResult(result: Pick<MessageScanResult, "verdict" | "scamCategory" | "sender" | "message">): CallerTag {
  const cat = (result.scamCategory || "").toLowerCase();
  if (result.verdict === "phishing") return "Scam / Phishing";
  if (cat.includes("promo") || cat.includes("marketing") || cat.includes("offer") || cat.includes("advertisement")) {
    return "Promotion";
  }
  if (result.verdict === "spam") return "Spam";
  if (
    cat.includes("bank") ||
    cat.includes("otp") ||
    cat.includes("transaction") ||
    cat.includes("delivery") ||
    cat.includes("service") ||
    /^[A-Z]{2}-[A-Z0-9]{4,9}(?:-[STG])?$/i.test(result.sender.trim())
  ) {
    return "Company / Bank";
  }
  return "Safe";
}

export function recordLearnedMessage(
  sender: string,
  message: string,
  tag: CallerTag,
  isExplicitUserCorrection = false
): LearnerStats {
  const state = loadState();
  const weight = isExplicitUserCorrection ? 3 : 1;

  state.totalMessages += 1;
  if (isExplicitUserCorrection) {
    state.userCorrections += 1;
  }
  state.categoryCounts[tag] = (state.categoryCounts[tag] || 0) + 1;

  const cleanSender = sender.trim();
  if (cleanSender.length >= 3) {
    const key = normalizeSender(cleanSender);
    const existing = state.senders[key] || {
      sender: cleanSender,
      counts: {},
      lastSeen: new Date().toISOString(),
    };
    existing.sender = cleanSender;
    existing.counts[tag] = (existing.counts[tag] || 0) + weight;
    existing.lastSeen = new Date().toISOString();
    state.senders[key] = existing;
  }

  const tokens = extractTokens(message);
  for (const token of tokens) {
    if (!state.tokenCounts[token]) {
      state.tokenCounts[token] = {};
    }
    const bucket = state.tokenCounts[token]!;
    bucket[tag] = (bucket[tag] || 0) + weight;
  }

  // Cap token map to avoid unbounded localStorage growth
  const allTokens = Object.keys(state.tokenCounts);
  if (allTokens.length > 600) {
    const ranked = allTokens
      .map((t) => ({
        t,
        sum: Object.values(state.tokenCounts[t] || {}).reduce((a, b) => a + (b || 0), 0),
      }))
      .sort((a, b) => b.sum - a.sum)
      .slice(0, 450);
    const pruned: LearnerState["tokenCounts"] = {};
    for (const item of ranked) {
      pruned[item.t] = state.tokenCounts[item.t];
    }
    state.tokenCounts = pruned;
  }

  saveState(state);
  return getLearnerStatsFromState(state);
}

export function predictFromLearned(sender: string, message: string): LearnedPrediction | null {
  const state = loadState();
  if (state.totalMessages === 0) return null;

  const cleanSender = sender.trim();
  if (cleanSender.length >= 3) {
    const rec = state.senders[normalizeSender(cleanSender)];
    if (rec) {
      let bestTag: CallerTag | null = null;
      let bestCount = 0;
      let totalHits = 0;
      for (const tag of ALL_CALLER_TAGS) {
        const c = rec.counts[tag] || 0;
        totalHits += c;
        if (c > bestCount) {
          bestCount = c;
          bestTag = tag;
        }
      }
      if (bestTag && bestCount >= 1) {
        const conf = Math.min(96, Math.round((bestCount / Math.max(1, totalHits)) * 75 + Math.min(21, bestCount * 7)));
        return {
          tag: bestTag,
          confidence: conf,
          senderHits: totalHits,
          matchedWords: [],
          totalLearned: state.totalMessages,
          reason: `Learned sender "${rec.sender}" previously marked as ${bestTag} (${totalHits}x).`,
        };
      }
    }
  }

  const tokens = extractTokens(message);
  if (tokens.length < 2) return null;

  const scores: Record<CallerTag, number> = {
    "Company / Bank": 0,
    Promotion: 0,
    Spam: 0,
    "Scam / Phishing": 0,
    Safe: 0,
  };
  const evidenceByTag: Record<CallerTag, string[]> = {
    "Company / Bank": [],
    Promotion: [],
    Spam: [],
    "Scam / Phishing": [],
    Safe: [],
  };

  for (const token of tokens) {
    const bucket = state.tokenCounts[token];
    if (!bucket) continue;
    const totalForToken = Object.values(bucket).reduce((a, b) => a + (b || 0), 0);
    if (totalForToken < 1) continue;
    for (const tag of ALL_CALLER_TAGS) {
      const c = bucket[tag] || 0;
      if (c > 0) {
        const specificity = c / totalForToken;
        scores[tag] += Math.log1p(c) * specificity;
        if (specificity >= 0.6) {
          evidenceByTag[tag].push(token);
        }
      }
    }
  }

  const ranked = ALL_CALLER_TAGS.map((tag) => ({ tag, score: scores[tag] })).sort((a, b) => b.score - a.score);
  const top = ranked[0];
  const second = ranked[1];
  const evidence = evidenceByTag[top.tag].slice(0, 4);

  if (top.score < 1.2 || evidence.length < 2) return null;

  const margin = top.score - second.score;
  const confidence = Math.min(92, Math.max(45, Math.round(48 + margin * 18)));

  return {
    tag: top.tag,
    confidence,
    senderHits: 0,
    matchedWords: evidence,
    totalLearned: state.totalMessages,
    reason: `Learned from your previous messages: matches "${evidence.join(", ")}" (${top.tag}).`,
  };
}

function getLearnerStatsFromState(state: LearnerState): LearnerStats {
  return {
    totalMessages: state.totalMessages,
    totalSenders: Object.keys(state.senders).length,
    userCorrections: state.userCorrections,
    categoryCounts: { ...state.categoryCounts },
  };
}

export function getLearnerStats(): LearnerStats {
  return getLearnerStatsFromState(loadState());
}

export function clearLearnedMemory(): LearnerStats {
  const fresh = emptyState();
  saveState(fresh);
  return getLearnerStatsFromState(fresh);
}
