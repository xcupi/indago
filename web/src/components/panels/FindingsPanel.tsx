import { useEffect, useState } from "react";
import { Download, ExternalLink } from "lucide-react";
import { Badge, SeverityBadge, VerdictBadge } from "@/components/ui/badge";
import { Card, CardContent } from "@/components/ui/card";
import { Dialog, DialogContent } from "@/components/ui/controls";
import { Code, Empty, LoadError, Loading } from "@/components/ui/misc";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { useApi } from "@/lib/api";
import type { Finding } from "@/lib/types";
import { formatTime, shortId } from "@/lib/utils";
import { Pagination, usePagination } from "@/components/Pagination";
import { PayloadDoctor } from "./PayloadDoctor";
import { decodeDetail, YesWeHackDraftBar } from "./shared";

/* Findings ---------------------------------------------------------------- */

function CSRFEvidenceReview({ scanId, findingId }: { scanId: string; findingId: string }) {
  const { data, error, loading } = useApi<{
    csrf_evidence_review?: {
      requests_read: number;
      requests_with_credentials: number;
      response_statuses: number[];
      browser_artifacts_linked: number;
      unread_or_unreviewed: number;
    };
  }>(`/api/scans/${encodeURIComponent(scanId)}/findings/${encodeURIComponent(findingId)}`);
  const review = data?.csrf_evidence_review;
  if (error) return <LoadError resource="stored CSRF evidence" error={error} />;
  if (loading) return <Loading label="Reviewing stored CSRF evidence…" />;
  if (!review) return null;
  return (
    <section aria-label="Automatic CSRF evidence review" className="space-y-2 rounded-md border border-border p-3 text-xs">
      <h3 className="font-medium">Automatic CSRF evidence review</h3>
      <dl className="grid gap-1 sm:grid-cols-[auto_1fr] sm:gap-x-4">
        <dt>Recorded Cookie or Authorization</dt>
        <dd className="tabular-nums">{review.requests_read ? `${review.requests_with_credentials} of ${review.requests_read} readable request captures` : "None readable"}</dd>
        <dt>Recorded HTTP statuses</dt>
        <dd>{review.response_statuses.join(", ") || "None readable"}</dd>
        <dt>Linked browser artifacts</dt>
        <dd className="tabular-nums">{review.browser_artifacts_linked}</dd>
        {review.unread_or_unreviewed > 0 ? <>
          <dt>HTTP captures outside this review</dt>
          <dd className="tabular-nums">{review.unread_or_unreviewed}</dd>
        </> : null}
      </dl>
      <p className="text-muted-foreground">
        Confirmation requires independent evidence of browser behavior and the resulting action.
      </p>
    </section>
  );
}

export function FindingsPanel({ scanId }: { scanId: string }) {
  const policy = useApi<{ target_read_only: boolean }>("/api/capabilities");
  const [verdict, setVerdict] = useState("");
  const [severity, setSeverity] = useState("");
  const [selected, setSelected] = useState<Finding | null>(null);
  const findings = useApi<Finding[]>(
    `/api/scans/${scanId}/findings${verdict ? `?verdict=${verdict}` : ""}`,
    [verdict],
    5000,
  );

  const rows = (findings.data ?? []).filter((f) => !severity || f.severity === severity);
  const paged = usePagination(rows);
  useEffect(() => {
    paged.setPage(1);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [verdict, severity]);

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-1.5">
        {[
          ["", "All"],
          ["confirmed", "Confirmed"],
          ["rejected", "Rejected"],
          ["inconclusive", "Inconclusive"],
        ].map(([value, label]) => (
          <button
            key={value}
            onClick={() => setVerdict(value)}
            className={`rounded-md border px-2.5 py-1 text-[11px] ${
              verdict === value
                ? "border-emerald-200 dark:border-emerald-700 bg-emerald-50 dark:bg-emerald-950/50 text-emerald-700 dark:text-emerald-400"
                : "border-border text-muted-foreground hover:bg-muted"
            }`}
          >
            {label}
          </button>
        ))}
        <span className="mx-1 h-4 w-px bg-muted" />
        {["", "critical", "high", "medium", "low"].map((value) => (
          <button
            key={value}
            onClick={() => setSeverity(value)}
            className={`rounded-md border px-2.5 py-1 text-[11px] ${
              severity === value
                ? "border-border bg-muted text-foreground"
                : "border-border text-muted-foreground hover:bg-muted"
            }`}
          >
            {value || "Any severity"}
          </button>
        ))}
      </div>

      {findings.loading && !findings.data ? (
        <Loading />
      ) : rows.length === 0 ? (
        <Empty>No findings match this filter.</Empty>
      ) : (
        <Card>
          <CardContent className="p-0">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Verdict</TableHead>
                  <TableHead>Severity</TableHead>
                  <TableHead>Finding</TableHead>
                  <TableHead>Class</TableHead>
                  <TableHead>Seen</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {paged.rows.map((f) => (
                  <TableRow key={f.id} className="cursor-pointer" onClick={() => setSelected(f)}>
                    <TableCell>
                      {f.provenance?.assessment === "configuration_observed" ? (
                        <Badge tone="neutral">Observed</Badge>
                      ) : <VerdictBadge verdict={f.verdict} />}
                      {f.review_reason === "browser_artifacts_withheld" ? (
                        <span className="mt-1 block text-[11px] text-muted-foreground">Limited evidence</span>
                      ) : null}
                    </TableCell>
                    <TableCell>
                      <SeverityBadge severity={f.severity} />
                    </TableCell>
                    <TableCell className="max-w-[34rem]">
                      <div className="truncate text-xs text-foreground">{f.title}</div>
                      <div className="truncate text-[11px] text-muted-foreground">{f.summary}</div>
                    </TableCell>
                    <TableCell>
                      <Badge tone="violet">{f.vuln_class}</Badge>
                    </TableCell>
                    <TableCell className="text-[11px] text-muted-foreground">{formatTime(f.updated_at ?? f.created_at)}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}
      <Pagination {...paged} />

      <Dialog open={Boolean(selected)} onOpenChange={(v) => !v && setSelected(null)}>
        {selected ? (
          <DialogContent
            title={selected.title}
            description={`${selected.vuln_class} · ${selected.provenance?.assessment === "configuration_observed" ? "observed" : selected.verdict} · ${selected.severity} · confidence ${selected.confidence}`}
            className="max-w-3xl"
          >
            <div className="max-h-[65vh] space-y-3 overflow-y-auto pr-1">
              <p className="text-xs leading-relaxed text-foreground">{selected.summary}</p>
              {selected.review_reason === "browser_artifacts_withheld" ? (
                <p className="text-xs leading-relaxed text-muted-foreground">{selected.review_reason_label}</p>
              ) : null}
              <div className="flex flex-wrap gap-2 text-[11px] text-muted-foreground">
                <span className="mono">id {shortId(selected.id)}</span>
                <span className="mono">engine {selected.provenance?.engine ?? "—"}</span>
                <span className="mono">source {selected.provenance?.discovery_source ?? "—"}</span>
              </div>
              {selected.vuln_class === "csrf" ? (
                <CSRFEvidenceReview key={selected.id} scanId={scanId} findingId={selected.id} />
              ) : null}
              {selected.verdict === "confirmed" && policy.data?.target_read_only === false ? (
                <div className="space-y-2">
                  <div>
                    <a
                      href={`/api/scans/${scanId}/findings/${selected.id}/poc`}
                      className="inline-flex items-center gap-1 rounded-md border border-border px-2 py-1 text-[11px] text-emerald-700 dark:text-emerald-400 hover:bg-muted"
                    >
                      <Download className="size-3" /> download PoC (standalone HTML)
                    </a>
                  </div>
                  <YesWeHackDraftBar scanId={scanId} findingId={selected.id} />
                </div>
              ) : null}
              {selected.evidence_ids?.length ? (
                <div className="flex flex-wrap gap-2">
                  {selected.evidence_ids.map((id) => (
                    <a
                      key={id}
                      href={`/api/evidence/${id}/content`}
                      target="_blank"
                      rel="noreferrer"
                      className="inline-flex items-center gap-1 rounded-md border border-border px-2 py-1 text-[11px] text-emerald-700 dark:text-emerald-400 hover:bg-muted"
                    >
                      evidence {shortId(id)} <ExternalLink className="size-3" />
                    </a>
                  ))}
                </div>
              ) : null}
              {selected.detail && selected.provenance?.assessment ? (
                <details>
                  <summary className="cursor-pointer text-xs text-muted-foreground">Recorded engine observations</summary>
                  <Code>{JSON.stringify(decodeDetail(selected.detail), null, 2)}</Code>
                </details>
              ) : selected.detail ? (
                <Code>{JSON.stringify(decodeDetail(selected.detail), null, 2)}</Code>
              ) : null}
              <PayloadDoctor scanId={scanId} finding={selected} />
            </div>
          </DialogContent>
        ) : null}
      </Dialog>
    </div>
  );
}
