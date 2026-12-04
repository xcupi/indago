import { useEffect, useState } from "react";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { api, refreshAll, useApi } from "@/lib/api";
import type { ProvidersResponse } from "./shared";

/* AI advisory ------------------------------------------------------------- */

interface AIUsageResponse {
  calls: number;
  prompt_tokens: number;
  completion_tokens: number;
  total_tokens: number;
  estimated_cost_usd?: number;
  cost_known?: boolean;
}

/** Ask the selected model for advisory guidance about this scan. The result is
 * prose only: it never changes a verdict, an ordering, or the scan itself. */
export function AIAssistPanel({ scanId }: { scanId: string }) {
  const providers = useApi<ProvidersResponse>("/api/llm/providers");
  const usage = useApi<AIUsageResponse>(`/api/scans/${scanId}/ai/usage`);
  const [provider, setProvider] = useState("");
  const [model, setModel] = useState("");
  const [models, setModels] = useState<string[]>([]);
  const [kind, setKind] = useState("prioritize");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState<{ text: string; provider: string; model: string } | null>(null);

  const usable = (providers.data?.providers ?? []).filter((p) => p.configured && !p.report_only);
  const savedDefault = providers.data?.default;
  const effective = usable.find((p) => p.provider === (provider || savedDefault))?.provider || (!savedDefault ? usable[0]?.provider : "") || "";

  // Use the selected provider's API model catalog where available.
  useEffect(() => {
    let alive = true;
    setModels([]);
    setModel("");
    if (!effective) return;
    api<{ models: string[] }>("/api/llm/models", { method: "POST", body: { provider: effective } })
      .then((res) => alive && setModels(res.models ?? []))
      .catch(() => {});
    return () => {
      alive = false;
    };
  }, [effective]);

  async function run() {
    setBusy(true);
    setError("");
    try {
      const res = await api<{ text: string; provider: string; model: string }>(
        `/api/scans/${scanId}/ai/assist`,
        { method: "POST", body: { kind, provider: effective, model: model || undefined } },
      );
      setResult(res);
      refreshAll();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card>
      <CardContent className="space-y-3 p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <div className="text-sm font-medium text-foreground">AI advisory</div>
            <p className="text-[11px] text-muted-foreground">
              Advisory only — the scanner decides what is tested and what is confirmed. Safe to run while the scan is running.
            </p>
          </div>
          {usable.length === 0 ? (
            <span className="text-[11px] text-amber-700 dark:text-amber-400">
              no provider configured — set one in Settings
            </span>
          ) : null}
        </div>
        <div className="flex flex-wrap items-end gap-2">
          <label className="flex flex-col gap-1 text-[11px] text-muted-foreground">
            Provider
            <select
              className="h-8 rounded-md border border-border bg-background px-2 text-xs"
              value={effective}
              onChange={(e) => setProvider(e.target.value)}
            >
              {!effective ? <option value="">{usable.length ? "Select a provider…" : "none"}</option> : null}
              {usable.map((p) => (
                <option key={p.provider} value={p.provider}>
                  {p.label}
                  {p.model ? ` · ${p.model}` : ""}
                </option>
              ))}
            </select>
          </label>
          <label className="flex flex-col gap-1 text-[11px] text-muted-foreground">
            Model
            <select
              className="h-8 max-w-[16rem] rounded-md border border-border bg-background px-2 text-xs"
              value={model}
              onChange={(e) => setModel(e.target.value)}
            >
              <option value="">provider default</option>
              {models.map((m) => (
                <option key={m} value={m}>{m}</option>
              ))}
            </select>
          </label>
          <label className="flex flex-col gap-1 text-[11px] text-muted-foreground">
            Ask
            <select
              className="h-8 rounded-md border border-border bg-background px-2 text-xs"
              value={kind}
              onChange={(e) => setKind(e.target.value)}
            >
              <option value="prioritize">prioritize endpoints</option>
              <option value="triage">triage findings</option>
              <option value="next_steps">next manual checks</option>
            </select>
          </label>
          <Button size="sm" onClick={run} disabled={busy || !effective}>
            {busy ? "Asking…" : "Ask model"}
          </Button>
          {result ? (
            <span className="text-[11px] text-muted-foreground">
              {result.provider} · {result.model}
            </span>
          ) : null}
          {usage.data && usage.data.calls > 0 ? (
            <span className="text-[11px] text-muted-foreground">
              AI usage: {usage.data.total_tokens.toLocaleString()} tokens over {usage.data.calls} call
              {usage.data.calls === 1 ? "" : "s"} ({usage.data.prompt_tokens.toLocaleString()} prompt /{" "}
              {usage.data.completion_tokens.toLocaleString()} completion)
              {usage.data.cost_known && typeof usage.data.estimated_cost_usd === "number"
                ? ` · ~$${usage.data.estimated_cost_usd.toFixed(4)}`
                : " · Cost estimate unavailable"}
            </span>
          ) : null}
        </div>
        {error ? <p className="text-[11px] text-red-700 dark:text-red-400">{error}</p> : null}
        {result ? (
          <pre className="mono max-h-72 overflow-auto whitespace-pre-wrap rounded-md border border-border bg-muted/40 p-3 text-[11px] text-foreground">
            {result.text}
          </pre>
        ) : null}
      </CardContent>
    </Card>
  );
}
