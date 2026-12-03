export type Verdict = "trusted" | "clean" | "suspicious" | "malicious";

export interface Finding {
  id: string;
  title: string;
  kind: "hash" | "yara" | "heuristic" | "allowlist" | "detector";
  severity: "info" | "low" | "medium" | "high";
  weight: number;
  source: string;
  detail: string;
}

export interface Reputation {
  source: string;
  known: boolean | null;
  malicious: number;
  suspicious: number;
  total: number;
  permalink?: string;
  analysedAt?: number;
}

export interface ScanResult {
  sha256: string;
  md5: string;
  sha1: string;
  size: number;
  verdict: Verdict;
  score: number;
  findings: Finding[];
  facts: Record<string, unknown>;
  sources_total: number;
  duration_ms: number;
  engine: string;
  reputation: Reputation;
}

/** React Native file descriptor as accepted by FormData. */
export interface NativeFile { uri: string; name: string; type?: string }

export interface CxClientOptions {
  baseUrl: string;
  apiKey?: string;
  timeoutMs?: number;
  fetch?: typeof fetch;
}

export class CxEngineError extends Error {
  constructor(message: string, public status: number) {
    super(message);
    this.name = "CxEngineError";
  }
}

export class CxEngineClient {
  private base: string;
  private f: typeof fetch;

  constructor(private opts: CxClientOptions) {
    this.base = opts.baseUrl.replace(/\/+$/, "");
    this.f = opts.fetch ?? fetch;
  }

  private async req<T>(path: string, init: RequestInit = {}, signal?: AbortSignal): Promise<T> {
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), this.opts.timeoutMs ?? 15_000);
    signal?.addEventListener("abort", () => ctl.abort());
    try {
      const headers: Record<string, string> = { ...(init.headers as Record<string, string>) };
      if (this.opts.apiKey) headers["X-API-Key"] = this.opts.apiKey;
      const res = await this.f(this.base + path, { ...init, headers, signal: ctl.signal });
      if (!res.ok) throw new CxEngineError(await res.text().catch(() => res.statusText), res.status);
      return (await res.json()) as T;
    } finally {
      clearTimeout(timer);
    }
  }

  health() {
    return this.req<{ status: string; version: string; counts: Record<string, number> }>("/healthz");
  }

  /** Privacy friendly: only the hash leaves the device. */
  lookupHash(hash: string, signal?: AbortSignal) {
    return this.req<ScanResult>(`/v1/hash/${hash.toLowerCase()}`, {}, signal);
  }

  checkHashes(hashes: string[]) {
    return this.req<Record<string, ScanResult>>("/v1/hashes/check", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ hashes }),
    });
  }

  /** Full scan: uploads the file. Use for server-side pipelines or when the user opts in. */
  scanFile(file: Blob | NativeFile, signal?: AbortSignal) {
    const form = new FormData();
    form.append("file", file as unknown as Blob);
    return this.req<ScanResult>("/v1/scan", { method: "POST", body: form }, signal);
  }

  triggerUpdate() {
    return this.req<{ status: string }>("/v1/update", { method: "POST" });
  }
}

/** The engine already returns a cx-store compatible Reputation; this keeps the mapping in one place. */
export function toReputation(r: ScanResult): Reputation {
  return r.reputation;
}
