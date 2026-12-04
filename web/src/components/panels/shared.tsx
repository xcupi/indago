import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { api, useApi } from "@/lib/api";

export function decodeDetail(detail?: string): unknown {
  if (!detail) return undefined;
  try {
    const text = atob(detail);
    return JSON.parse(text);
  } catch {
    return detail;
  }
}

export function YesWeHackDraftBar({
  scanId,
  findingId,
  disabled,
}: {
  scanId: string;
  findingId?: string;
  disabled?: boolean;
}) {
  const policy = useApi<{ target_read_only: boolean }>("/api/capabilities");
  const [programSlug, setProgramSlug] = useState("");
  const [draftId, setDraftId] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState<{
    action: string;
    draft_id?: string;
    program_slug: string;
    url?: string;
    submitted: boolean;
  } | null>(null);

  async function saveDraft() {
    setBusy(true);
    setError("");
    setResult(null);
    try {
      const body: Record<string, string> = {};
      if (programSlug.trim()) body.program_slug = programSlug.trim();
      if (findingId) body.finding_id = findingId;
      if (draftId.trim()) body.draft_id = draftId.trim();
      const res = await api<{
        action: string;
        draft_id?: string;
        program_slug: string;
        url?: string;
        submitted: boolean;
      }>(`/api/scans/${scanId}/bounty/yeswehack/draft`, { method: "POST", body });
      setResult(res);
      if (res.draft_id) setDraftId(res.draft_id);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  if (policy.data?.target_read_only !== false) return null;

  return (
    <div className="space-y-1.5 rounded-md border border-border p-2.5">
      <div className="flex flex-wrap items-center gap-2">
        <Input
          className="h-7 w-40 text-xs"
          value={programSlug}
          onChange={(e) => setProgramSlug(e.target.value)}
          placeholder="Program slug (optional)"
          aria-label="YesWeHack program slug"
        />
        <Input
          className="h-7 w-36 text-xs"
          value={draftId}
          onChange={(e) => setDraftId(e.target.value)}
          placeholder="Draft ID (update)"
          aria-label="YesWeHack draft ID"
        />
        <Button size="sm" variant="outline" onClick={saveDraft} disabled={busy || disabled}>
          {busy ? "Saving draft…" : "Draft to YesWeHack (no submit)"}
        </Button>
      </div>
      {error ? <div className="text-[11px] text-red-700 dark:text-red-400">{error}</div> : null}
      {result ? (
        <div className="text-[11px] text-emerald-700 dark:text-emerald-400">
          Draft {result.action} on {result.program_slug}
          {result.draft_id ? ` (id: ${result.draft_id})` : ""} — NOT submitted (manual submit only).
          {result.url ? (
            <>
              {" "}
              <a href={result.url} target="_blank" rel="noreferrer" className="underline">
                open draft
              </a>
            </>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}

/* AI provider availability (shared by Reports, AI advisory, Payload doctor) */

export interface ProviderAvailability {
  provider: string;
  label: string;
  configured: boolean;
  report_only?: boolean;
  model?: string;
  source?: string;
}

export interface ProvidersResponse {
  providers: ProviderAvailability[];
  default?: string;
}
