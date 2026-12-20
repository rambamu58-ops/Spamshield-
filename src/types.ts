export type Verdict = "safe" | "spam" | "phishing";

export type MessageChannel = "SMS" | "WhatsApp" | "Email";

export type ActiveTab = "scanner" | "links" | "alerts" | "history" | "guide";

export interface AlertSettings {
  vibrate: boolean;
  sound: boolean;
  voice: boolean;
  notifications: boolean;
  autoScanOnPaste: boolean;
  messageReadPermission: boolean;
  autoReadClipboardOnFocus: boolean;
  language: "hi" | "en";
}

export type CallerTag =
  | "Scam / Phishing"
  | "Spam"
  | "Promotion"
  | "Company / Bank"
  | "Safe";

export interface IncomingAlert {
  id: string;
  verdict: Verdict;
  riskScore: number;
  title: string;
  callerTag?: CallerTag;
  learnedNote?: string;
  message: string;
  channel: MessageChannel;
  sender?: string;
  reasons: string[];
  spokenText: string;
}

export interface BlockedSender {
  id: string;
  sender: string;
  note: string;
  blockedAt: string;
}

export interface RedFlag {
  title: string;
  evidence: string;
  reason: string;
  severity: "low" | "medium" | "high";
}

export interface ReportChannel {
  label: string;
  value: string;
  purpose: string;
}

export interface UrlCheckSignal {
  name: string;
  status: "pass" | "warning" | "danger";
  detail: string;
}

export interface UrlAnalysis {
  originalUrl: string;
  normalizedUrl: string;
  hostname: string;
  scheme: string;
  isIpAddress: boolean;
  isShortener: boolean;
  spoofedBrand: string | null;
  riskScore: number;
  verdict: Verdict;
  indicatorLabel: string;
  indicatorColor: "green" | "orange" | "red";
  indicatorHex: string;
  flags: string[];
  signals: UrlCheckSignal[];
  advice: string;
}

export interface WebSource {
  title: string;
  url: string;
}

export interface MessageScanResult {
  verdict: Verdict;
  riskScore: number;
  scamCategory: string;
  summary: string;
  hinglishSummary: string;
  researchSummary?: string;
  researchUsed?: boolean;
  sources?: WebSource[];
  redFlags: RedFlag[];
  advice: string[];
  reportChannels: ReportChannel[];
  whatsappWarning: string;
  extractedUrls: UrlAnalysis[];
  channel: MessageChannel;
  sender: string;
  message: string;
  scannedAt: string;
}

export interface LinkAiInsight {
  verdict: Verdict;
  riskScore: number;
  summary: string;
  hinglishSummary: string;
  impersonationTarget: string;
  researchSummary?: string;
  researchUsed?: boolean;
  sources?: WebSource[];
  advice: string[];
}

export interface HistoryItem {
  id: string;
  type: "message" | "link";
  title: string;
  preview: string;
  verdict: Verdict;
  riskScore: number;
  channel?: MessageChannel;
  createdAt: string;
  messageResult?: MessageScanResult;
  linkResult?: {
    input: string;
    urls: UrlAnalysis[];
    aiInsight?: LinkAiInsight;
  };
}

export interface SamplePreset {
  id: string;
  label: string;
  channel: MessageChannel;
  sender: string;
  message: string;
  expectedHint: Verdict;
}
