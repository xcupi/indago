import { useEffect, useState } from "react";
import { FileText, Plus } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Switch } from "@/components/ui/controls";
import { Empty, LoadError, Loading } from "@/components/ui/misc";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api, refreshAll, useApi } from "@/lib/api";
import type { Finding, Report } from "@/lib/types";
import { formatTime, shortId } from "@/lib/utils";
import { ReportDownload, ReportPreview } from "@/components/ReportFile";
import { type ProvidersResponse, YesWeHackDraftBar } from "./shared";

/* Reports ----------------------------------------------------------------- */

// Formats the report API accepts, labelled with the file extension each is
// saved as so the operator knows what "Generate report" produces. PDF/HTML
// render inline; Markdown/JSON/SARIF preview as source.
const REPORT_FORMATS = [
  { value: "pdf", label: "PDF (.pdf)" },
  { value: "html", label: "HTML (.html)" },
  { value: "markdown", label: "Markdown (.md)" },
  { value: "json", label: "JSON (.json)" },
  { value: "sarif", label: "SARIF 2.1.0 (.sarif)" },
];

// Machine formats have no deliverable layout: they ignore the template and
// are previewed as source text rather than rendered inline.
const isMachineFormat = (format: string) => format === "json" || format === "sarif";

interface ReportAISummaryStatus {
  status: "added" | "failed" | "skipped";
  message: string;
}

export function ReportsPanel({ scanId }: { scanId: string }) {
  const reports = useApi<Report[]>(`/api/scans/${scanId}/reports`);
  const findings = useApi<Finding[]>(`/api/scans/${scanId}/findings?verdict=confirmed`);
  const [format, setFormat] = useState("pdf");
  const [template, setTemplate] = useState("pentest");
  const [mode, setMode] = useState("all");
  const [picked, setPicked] = useState<string[]>([]);
  const [ai, setAi] = useState(false);
  const [previewReport, setPreviewReport] = useState<Report | null>(null);
  const [aiProvider, setAiProvider] = useState("");
  const [aiModel, setAiModel] = useState("");
  const [aiModels, setAiModels] = useState<string[]>([]);
  const providers = useApi<ProvidersResponse>("/api/llm/providers");
  const aiProviders = (providers.data?.providers ?? []).filter((p) => p.configured);
  const aiEffective = aiProviders.find((p) => p.provider === (aiProvider || providers.data?.default))?.provider || aiProviders[0]?.provider || "";
  const summaryOnly = aiProviders.some((p) => p.provider === aiEffective && p.report_only);

  useEffect(() => {
    let alive = true;
    setAiModel("");
    setAiModels([]);
    if (!aiEffective) return;
    api<{ models: string[] }>("/api/llm/models", { method: "POST", body: { provider: aiEffective } })
      .then((res) => alive && setAiModels(res.models ?? []))
      .catch(() => {});
    return () => {
      alive = false;
    };
  }, [aiEffective]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [aiSummaryStatus, setAISummaryStatus] = useState<ReportAISummaryStatus | null>(null);
  const [reviewBusy, setReviewBusy] = useState(false);
  const [review, setReview] = useState<{
    verdict: string;
    summary?: string;
    issues?: { severity?: string; issue: string; fix?: string }[];
    missing_evidence?: string[];
    provider?: string;
    model?: string;
  } | null>(null);

  const confirmed = findings.data ?? [];
  const toggle = (id: string) =>
    setPicked((p) => (p.includes(id) ? p.filter((x) => x !== id) : [...p, id]));

  async function create() {
    setError("");
    setAISummaryStatus(null);
    if (mode === "selected" && picked.length === 0) {
      setError("Pick at least one finding for a selected report.");
      return;
    }
    setBusy(true);
    try {
      const body: Record<string, unknown> = { format, mode };
      if (!isMachineFormat(format)) body.template = template;
      if (mode === "selected") body.finding_ids = picked;
      if (ai) {
        body.ai_summary = true;
        if (aiEffective) body.ai_provider = aiEffective;
        if (aiModel) body.ai_model = aiModel;
      }
      const report = await api<Report & { ai_summary_status?: ReportAISummaryStatus }>(
        `/api/scans/${scanId}/reports`, { method: "POST", body },
      );
      setAISummaryStatus(report.ai_summary_status ?? null);
      refreshAll();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function runReview() {
    setReviewBusy(true);
    setError("");
    setReview(null);
    try {
      const body: Record<string, unknown> = { mode };
      if (aiEffective) body.provider = aiEffective;
      if (aiModel) body.model = aiModel;
      const out = await api<typeof review>(`/api/scans/${scanId}/ai/report-review`, { method: "POST", body });
      setReview(out);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setReviewBusy(false);
    }
  }

  const preview = new URLSearchParams({ mode });
  if (mode === "selected") picked.forEach((id) => preview.append("finding_id", id));

  return (
    <div className="space-y-3">
      <Card>
        <CardContent className="flex flex-wrap items-end gap-2 p-3">
          <div className="flex flex-col gap-1">
            <span className="text-[11px] uppercase tracking-wide text-muted-foreground">Format</span>
            <select
              className="h-8 rounded-md border border-border bg-background px-2 text-xs"
              value={format}
              onChange={(e) => setFormat(e.target.value)}
            >
              {REPORT_FORMATS.map((f) => (
                <option key={f.value} value={f.value}>
                  {f.label}
                </option>
              ))}
            </select>
          </div>
          {!isMachineFormat(format) ? (
            <div className="flex flex-col gap-1">
              <span className="text-[11px] uppercase tracking-wide text-muted-foreground">Template</span>
              <select
                className="h-8 rounded-md border border-border bg-background px-2 text-xs"
                value={template}
                onChange={(e) => {
                  setTemplate(e.target.value);
                  // The platform takes Markdown; switch the format with it so
                  // the two choices cannot disagree.
                  if (
                    e.target.value === "yeswehack" ||
                    e.target.value === "hackerone" ||
                    e.target.value === "bugcrowd" ||
                    e.target.value === "intigriti"
                  ) {
                    setFormat("markdown");
                  }
                }}
              >
                <option value="pentest">pentest</option>
                <option value="bug_bounty">bug bounty</option>
                <option value="yeswehack">YesWeHack submission (markdown)</option>
                <option value="hackerone">HackerOne submission (markdown)</option>
                <option value="bugcrowd">Bugcrowd submission (markdown)</option>
                <option value="intigriti">Intigriti submission (markdown)</option>
                <option value="technical">technical</option>
              </select>
            </div>
          ) : null}
          <div className="flex flex-col gap-1">
            <span className="text-[11px] uppercase tracking-wide text-muted-foreground">Findings</span>
            <select
              className="h-8 rounded-md border border-border bg-background px-2 text-xs"
              value={mode}
              onChange={(e) => setMode(e.target.value)}
            >
              <option value="all">all</option>
              <option value="confirmed">confirmed only</option>
              <option value="selected">selected findings</option>
            </select>
          </div>
          <label className="flex items-center gap-2 text-[11px] text-muted-foreground">
            <Switch checked={ai} onCheckedChange={setAi} /> AI summary
          </label>
          {ai ? (
            <>
            <label className="flex flex-col gap-1 text-[11px] text-muted-foreground">
              Provider
              <select
                className="h-8 rounded-md border border-border bg-background px-2 text-xs"
                value={aiEffective}
                onChange={(e) => setAiProvider(e.target.value)}
              >
                {aiProviders.length === 0 ? <option value="">no provider configured</option> : null}
                {aiProviders.map((p) => (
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
                value={aiModel}
                onChange={(e) => setAiModel(e.target.value)}
              >
                <option value="">provider default</option>
                {aiModels.map((m) => (
                  <option key={m} value={m}>{m}</option>
                ))}
              </select>
            </label>
            </>
          ) : null}
          <Button size="sm" onClick={create} disabled={busy}>
            <Plus className="size-4" /> {busy ? "Generating…" : "Generate report"}
          </Button>
          <Button size="sm" variant="outline" onClick={runReview} disabled={reviewBusy || summaryOnly}
            title={summaryOnly ? "This provider is available for executive report summaries." : undefined}>
            {reviewBusy ? "Reviewing…" : "Review with AI"}
          </Button>
          <a
            href={`/api/scans/${scanId}/reports/preview?${preview.toString()}`}
            target="_blank"
            rel="noreferrer"
            className="text-[11px] text-emerald-700 dark:text-emerald-400 hover:underline"
          >
            selection summary
          </a>
          {error ? <span className="text-[11px] text-red-700 dark:text-red-400">{error}</span> : null}
          <p role="status" className={!aiSummaryStatus ? "sr-only" : `w-full text-xs ${aiSummaryStatus.status === "added" ? "text-emerald-700 dark:text-emerald-400" : "text-amber-800 dark:text-amber-300"}`}>
            {aiSummaryStatus?.message}
          </p>
          {review ? (
            <div className="w-full rounded-md border border-border p-2.5 text-[11px]">
              <div className="flex flex-wrap items-center gap-2">
                <span
                  className={`mono rounded px-1.5 py-0.5 text-[10px] ${
                    review.verdict === "READY"
                      ? "bg-emerald-100 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-300"
                      : review.verdict === "NEEDS FIXES"
                        ? "bg-amber-100 text-amber-900 dark:bg-amber-950 dark:text-amber-300"
                        : "bg-red-100 text-red-800 dark:bg-red-950 dark:text-red-300"
                  }`}
                >
                  {review.verdict}
                </span>
                <span className="text-muted-foreground">
                  {review.provider}/{review.model} · advisory, not a platform decision
                </span>
              </div>
              {review.summary ? <p className="mt-1">{review.summary}</p> : null}
              {review.issues?.length ? (
                <ul className="mt-1 space-y-1">
                  {review.issues.map((it, i) => (
                    <li key={i}>
                      <span className="mono text-[10px] uppercase text-muted-foreground">{it.severity ?? "issue"}</span>{" "}
                      {it.issue}
                      {it.fix ? <span className="text-muted-foreground"> — fix: {it.fix}</span> : null}
                    </li>
                  ))}
                </ul>
              ) : null}
              {review.missing_evidence?.length ? (
                <p className="mt-1 text-muted-foreground">missing evidence: {review.missing_evidence.join("; ")}</p>
              ) : null}
            </div>
          ) : null}
        </CardContent>
      </Card>

      {template === "yeswehack" || confirmed.length > 0 ? (
        <YesWeHackDraftBar
          scanId={scanId}
          findingId={mode === "selected" && picked.length === 1 ? picked[0] : undefined}
          disabled={confirmed.length === 0}
        />
      ) : null}

      {mode === "selected" ? (
        <Card>
          <CardContent className="space-y-2 p-3">
            <div className="text-[11px] uppercase tracking-wide text-muted-foreground">
              Confirmed findings ({confirmed.length})
            </div>
            {confirmed.length === 0 ? (
              <p className="text-[11px] text-muted-foreground">This scan has no confirmed findings to select.</p>
            ) : (
              <div className="max-h-56 space-y-1 overflow-y-auto pr-1">
                {confirmed.map((f) => (
                  <label key={f.id} className="flex items-start gap-2 text-xs text-foreground">
                    <input
                      type="checkbox"
                      className="mt-0.5"
                      checked={picked.includes(f.id)}
                      onChange={() => toggle(f.id)}
                    />
                    <span className="min-w-0">
                      <span className="block truncate">{f.title}</span>
                      <span className="mono block text-[10px] text-muted-foreground">{shortId(f.id)}</span>
                    </span>
                  </label>
                ))}
              </div>
            )}
            <div className="text-[11px] text-muted-foreground">{picked.length} selected</div>
          </CardContent>
        </Card>
      ) : null}

      {reports.error ? (
        <LoadError resource="reports" error={reports.error} />
      ) : reports.loading && !reports.data ? (
        <Loading />
      ) : (reports.data ?? []).length === 0 ? (
        <Empty>No reports generated for this scan yet.</Empty>
      ) : (
        <Card>
          <CardContent className="p-0">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Format</TableHead>
                  <TableHead>Template</TableHead>
                  <TableHead>ID</TableHead>
                  <TableHead>Created</TableHead>
                  <TableHead />
                </TableRow>
              </TableHeader>
              <TableBody>
                {(reports.data ?? []).map((r) => (
                  <TableRow key={r.id}>
                    <TableCell>
                      <Badge tone="success">
                        <FileText className="size-3" /> {r.format}
                      </Badge>
                    </TableCell>
                    <TableCell className="text-[11px] text-muted-foreground">{r.template || "—"}</TableCell>
                    <TableCell className="mono text-[11px] text-muted-foreground">{shortId(r.id)}</TableCell>
                    <TableCell className="text-[11px] text-muted-foreground">{formatTime(r.created_at)}</TableCell>
                    <TableCell className="text-right">
                      <div className="flex items-center justify-end gap-2">
                        <button
                          type="button"
                          className="text-[11px] text-emerald-700 hover:underline dark:text-emerald-400"
                          onClick={() => setPreviewReport(r)}
                        >
                          Preview
                        </button>
                        <ReportDownload report={r} />
                      </div>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}

      {previewReport ? (
        <ReportPreview key={previewReport.id} report={previewReport} onClose={() => setPreviewReport(null)} />
      ) : null}
    </div>
  );
}
