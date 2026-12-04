import { useEffect, useMemo, useState } from "react";
import { Trash2 } from "lucide-react";
import { PageTitle } from "@/components/Layout";
import NewScanDialog from "@/components/NewScanDialog";
import { Pagination, usePagination } from "@/components/Pagination";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Dialog, DialogContent } from "@/components/ui/controls";
import { Label } from "@/components/ui/input";
import { StateBadge } from "@/components/ui/badge";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Alert, Empty, LoadError, Loading, Stat } from "@/components/ui/misc";
import { api, refreshAll, useApi } from "@/lib/api";
import type { Project, Scan } from "@/lib/types";
import { navigate } from "@/lib/router";
import { formatTime, shortId } from "@/lib/utils";
import { selectedProject, setSelectedProject } from "@/components/Layout";

export default function Scans() {
  const policy = useApi<{ target_read_only: boolean }>("/api/capabilities");
  const targetQuery = new URLSearchParams(window.location.hash.split("?")[1] ?? "").get("target") ?? "";
  const [projectId, setProjectId] = useState(selectedProject());
  // The sidebar's project picker is shared context: follow it while this page
  // is open, instead of only reading it once at mount.
  useEffect(() => {
    const sync = () => setProjectId(selectedProject());
    window.addEventListener("indago:refresh", sync);
    return () => window.removeEventListener("indago:refresh", sync);
  }, []);
  const projects = useApi<Project[]>("/api/projects");
  const scans = useApi<Scan[]>("/api/scans", [], 5000);
  // A sidebar project can disappear (deleted project or a stale localStorage
  // value). Do not keep filtering the list by an id that no longer exists.
  useEffect(() => {
    if (!projects.data || !projectId) return;
    if (!projects.data.some((p) => p.id === projectId)) setSelectedProject("");
  }, [projectId, projects.data]);

  const [open, setOpen] = useState(Boolean(targetQuery));
  const [selected, setSelected] = useState<Record<string, boolean>>({});
  const [deleteTargets, setDeleteTargets] = useState<Scan[] | null>(null);
  const [bulkBusy, setBulkBusy] = useState(false);
  const [bulkNote, setBulkNote] = useState("");
  const [bulkErr, setBulkErr] = useState("");

  const filtered = useMemo(() => {
    const list = scans.data ?? [];
    return projectId ? list.filter((s) => s.project_id === projectId) : list;
  }, [scans.data, projectId]);

  const running = filtered.filter((s) => s.state === "running").length;
  const confirmed = filtered.reduce((n, s) => n + (s.stats?.findings_confirmed ?? 0), 0);

  const sortedScans = useMemo(
    () => [...filtered].sort((a, b) => (b.created_at ?? "").localeCompare(a.created_at ?? "")),
    [filtered],
  );
  const { page, setPage, pageSize, setPageSize, pages, start: pageStart, rows: pagedScans } =
    usePagination(sortedScans);
  const selectedScans = sortedScans.filter((scan) => selected[scan.id]);
  const allOnPage = pagedScans.length > 0 && pagedScans.every((s) => selected[s.id]);

  useEffect(() => {
    setSelected({});
    setPage(1);
  }, [projectId, setPage]);

  function togglePage(on: boolean) {
    setSelected((prev) => {
      const next = { ...prev };
      for (const s of pagedScans) next[s.id] = on;
      return next;
    });
  }

  async function confirmDeleteScans() {
    if (!deleteTargets || deleteTargets.length === 0) return;
    setBulkBusy(true);
    setBulkErr("");
    setBulkNote("");
    try {
      if (deleteTargets.length === 1) {
        const s = deleteTargets[0];
        await api(`/api/scans/${s.id}`, { method: "DELETE" });
        setSelected((prev) => {
          const next = { ...prev };
          delete next[s.id];
          return next;
        });
        setBulkNote(`Deleted scan ${shortId(s.id)} and its findings, evidence, and reports.`);
      } else {
        const res = await api<{
          deleted: number;
          failed: number;
          results: { scan_id: string; deleted: boolean; error?: string }[];
        }>("/api/scans/bulk-delete", {
          method: "POST",
          body: { scan_ids: deleteTargets.map((s) => s.id) },
        });
        const remaining: Record<string, boolean> = {};
        for (const r of res.results) {
          if (!r.deleted) remaining[r.scan_id] = true;
        }
        setSelected(remaining);
        setBulkNote(
          `Deleted ${res.deleted} scan(s) along with their findings, evidence, and reports.` +
            (res.failed ? ` ${res.failed} skipped.` : ""),
        );
        const firstErr = res.results.find((r) => !r.deleted && r.error)?.error;
        if (res.failed && firstErr) setBulkErr(firstErr);
      }
      setDeleteTargets(null);
      refreshAll();
    } catch (e) {
      setBulkErr((e as Error).message);
      setDeleteTargets(null);
    } finally {
      setBulkBusy(false);
    }
  }

  return (
    <div>
      <PageTitle
        title="Scans"
        subtitle={policy.data?.target_read_only ? "Stored scan history and evidence." : "One bounded run against one target scope. Progress and evidence are per scan."}
        actions={policy.data?.target_read_only === false ? (
          <NewScanDialog
            open={open}
            onOpenChange={setOpen}
            projectId={projectId}
            onProjectChange={setProjectId}
            projects={projects.data ?? []}
            initialTargetId={targetQuery}
          />
        ) : policy.data?.target_read_only ? (
          <Button size="sm" variant="outline" onClick={() => navigate(projectId ? `/projects/${projectId}` : "/projects")}>
            Read-only snapshots
          </Button>
        ) : null}
      />

      <div className="mb-4 grid grid-cols-2 gap-3 lg:grid-cols-4">
        <Stat label="Scans" value={scans.data ? filtered.length : "—"} />
        <Stat label="Running" value={scans.data ? running : "—"} tone={running ? "warn" : "default"} />
        <Stat label="Confirmed" value={scans.data ? confirmed : "—"} tone="danger" />
        <Stat
          label="Rejected"
          value={scans.data ? filtered.reduce((n, s) => n + (s.stats?.findings_rejected ?? 0), 0) : "—"}
          tone="success"
        />
      </div>

      <div className="mb-3 flex flex-wrap items-center gap-2 text-[11px] text-muted-foreground">
        <span className="uppercase tracking-wide">Project filter</span>
        <select
          className="h-8 rounded-md border border-border bg-background px-2 text-xs text-foreground"
          value={projectId}
          onChange={(e) => setSelectedProject(e.target.value)}
        >
          <option value="">All projects</option>
          {(projects.data ?? []).map((p) => (
            <option key={p.id} value={p.id}>{p.name}</option>
          ))}
        </select>
        {scans.data ? <span>{filtered.length === 1 ? "1 scan" : `${filtered.length} scans`}</span> : null}
      </div>

      <Card>
        <CardContent className="p-0">
          {scans.error ? (
            <div className="p-4"><LoadError resource="scans" error={scans.error} /></div>
          ) : scans.loading && !scans.data ? (
            <Loading />
          ) : filtered.length === 0 ? (
            <div className="p-4">
              <Empty>No scans in this project yet.</Empty>
            </div>
          ) : (
            <>
              <div className="flex flex-wrap items-center gap-3 border-b border-border px-3 py-2">
                <label className="flex items-center gap-2 text-xs text-foreground">
                  <input
                    type="checkbox"
                    checked={allOnPage}
                    onChange={(e) => togglePage(e.target.checked)}
                  />
                  Select all on this page
                </label>
                {selectedScans.length > 0 ? (
                  <>
                    <Button
                      size="sm"
                      variant="destructive"
                      disabled={bulkBusy}
                      onClick={() => setDeleteTargets(selectedScans)}
                    >
                      <Trash2 className="size-4" /> Delete selected ({selectedScans.length})
                    </Button>
                    <button
                      type="button"
                      className="text-[11px] text-muted-foreground hover:text-foreground"
                      onClick={() => setSelected({})}
                    >
                      Clear
                    </button>
                  </>
                ) : (
                  <span className="text-[11px] text-muted-foreground">
                    Select scans to delete them together.
                  </span>
                )}
                {bulkNote ? (
                  <span className="text-[11px] text-emerald-700 dark:text-emerald-400">{bulkNote}</span>
                ) : null}
              </div>
              {bulkErr ? (
                <div className="px-3 pt-2">
                  <Alert className="border-amber-200 text-amber-800 dark:border-amber-900 dark:text-amber-300">
                    {bulkErr}
                  </Alert>
                </div>
              ) : null}
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead className="w-8">
                      <input
                        type="checkbox"
                        aria-label="Select all scans on page"
                        checked={allOnPage}
                        onChange={(e) => togglePage(e.target.checked)}
                      />
                    </TableHead>
                    <TableHead>Scan</TableHead>
                    <TableHead>State</TableHead>
                    <TableHead>Profile</TableHead>
                    <TableHead>Endpoints</TableHead>
                    <TableHead>Confirmed</TableHead>
                    <TableHead>Created</TableHead>
                    <TableHead />
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {pagedScans.map((s) => (
                    <TableRow key={s.id} className="cursor-pointer" onClick={() => navigate(`/scans/${s.id}`)}>
                      <TableCell onClick={(e) => e.stopPropagation()}>
                        <input
                          type="checkbox"
                          aria-label={`Select scan ${shortId(s.id)}`}
                          checked={Boolean(selected[s.id])}
                          onChange={(e) => setSelected((prev) => ({ ...prev, [s.id]: e.target.checked }))}
                        />
                      </TableCell>
                      <TableCell>
                        <div className="mono text-[11px] text-muted-foreground">{shortId(s.id)}</div>
                        <div className="max-w-[26rem] truncate text-xs text-foreground">
                          {s.name || s.seed_urls?.[0] || "—"}
                        </div>
                      </TableCell>
                      <TableCell>
                        <StateBadge state={s.state} />
                      </TableCell>
                      <TableCell className="text-xs text-muted-foreground">{s.profile}</TableCell>
                      <TableCell className="tabular-nums">{s.stats?.endpoints_discovered ?? 0}</TableCell>
                      <TableCell className="tabular-nums">{s.stats?.findings_confirmed ?? 0}</TableCell>
                      <TableCell className="text-xs text-muted-foreground">{formatTime(s.created_at)}</TableCell>
                      <TableCell className="text-right">
                        <Button
                          size="sm"
                          variant="ghost"
                          className="text-red-600 dark:text-red-400"
                          disabled={s.state === "running" || s.state === "canceling"}
                          onClick={(e) => {
                            e.stopPropagation();
                            setDeleteTargets([s]);
                          }}
                        >
                          delete
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
              <Pagination
                page={page}
                pageSize={pageSize}
                pages={pages}
                total={sortedScans.length}
                start={pageStart}
                setPage={setPage}
                setPageSize={setPageSize}
              />
            </>
          )}
        </CardContent>
      </Card>

      <Dialog open={Boolean(deleteTargets)} onOpenChange={(v) => { if (!v && !bulkBusy) setDeleteTargets(null); }}>
        <DialogContent
          title={
            deleteTargets && deleteTargets.length > 1
              ? `Delete ${deleteTargets.length} scans?`
              : `Delete scan ${deleteTargets?.[0] ? shortId(deleteTargets[0].id) : ""}?`
          }
          description="Findings and reports belong to their scan, so deleting a scan removes its related data too."
        >
          {deleteTargets ? (
            <div className="space-y-3 text-xs">
              {(() => {
                const activeCount = deleteTargets.filter(
                  (s) => s.state === "running" || s.state === "canceling",
                ).length;
                const confirmedCount = deleteTargets.reduce(
                  (sum, s) => sum + (s.stats?.findings_confirmed ?? 0),
                  0,
                );
                const endpointsCount = deleteTargets.reduce(
                  (sum, s) => sum + (s.stats?.endpoints_discovered ?? 0),
                  0,
                );
                return (
                  <>
                    <div className="rounded-md border border-border bg-muted/30 p-3 space-y-1">
                      <p className="font-medium text-foreground">
                        This permanently removes for the selected {deleteTargets.length === 1 ? "scan" : `${deleteTargets.length} scans`}:
                      </p>
                      <ul className="list-disc pl-4 text-muted-foreground space-y-0.5">
                        <li>
                          All findings (including <span className="font-medium text-foreground">{confirmedCount}</span> confirmed) &amp; <span className="font-medium text-foreground">{endpointsCount}</span> discovered endpoints
                        </li>
                        <li>All stored HTTP/DOM evidence blobs &amp; AI task history</li>
                        <li>All generated reports (PDF, HTML, JSON, Markdown, SARIF)</li>
                      </ul>
                    </div>
                    {activeCount > 0 ? (
                      <Alert className="border-amber-200 text-amber-800 dark:border-amber-900 dark:text-amber-300">
                        {activeCount} selected scan(s) are currently running or canceling and will be skipped automatically.
                      </Alert>
                    ) : null}
                  </>
                );
              })()}
              <div className="flex justify-end gap-2">
                <Button variant="ghost" size="sm" disabled={bulkBusy} onClick={() => setDeleteTargets(null)}>
                  Cancel
                </Button>
                <Button variant="destructive" size="sm" disabled={bulkBusy} onClick={confirmDeleteScans}>
                  {bulkBusy ? "Deleting…" : "Delete permanently"}
                </Button>
              </div>
            </div>
          ) : null}
        </DialogContent>
      </Dialog>
    </div>
  );
}

export function ScansHint() {
  return <Label>Scans</Label>;
}