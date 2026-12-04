import { useEffect, useState } from "react";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent } from "@/components/ui/card";
import { Switch } from "@/components/ui/controls";
import { Input } from "@/components/ui/input";
import { Empty, Loading } from "@/components/ui/misc";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { useApi } from "@/lib/api";
import { Pagination } from "@/components/Pagination";

/* Explorer ---------------------------------------------------------------- */

interface ExplorerItem {
  id: string;
  method: string;
  url: string;
  source?: string;
  content_type?: string;
  status: string;
  gap: boolean;
  dom_scheduled?: boolean;
  parameters?: Array<{ name?: string; location?: string; gap?: boolean }>;
  dom?: Array<{ source?: string; sink?: string }>;
}

interface ExplorerResponse {
  total: number;
  limit: number;
  offset: number;
  summary?: Record<string, unknown>;
  items: ExplorerItem[];
}

export function ExplorerPanel({ scanId }: { scanId: string }) {
  const [q, setQ] = useState("");
  const [gaps, setGaps] = useState(false);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(25);
  useEffect(() => {
    setPage(1);
  }, [q, gaps]);
  const query = new URLSearchParams();
  if (q.trim()) query.set("q", q.trim());
  if (gaps) query.set("gaps", "1");
  query.set("limit", String(pageSize));
  query.set("offset", String((page - 1) * pageSize));
  const explorer = useApi<ExplorerResponse>(`/api/scans/${scanId}/explorer?${query.toString()}`, [q, gaps, page, pageSize], 5000);
  const total = explorer.data?.total ?? 0;
  const pages = Math.max(1, Math.ceil(total / pageSize));
  useEffect(() => {
    if (page > pages) setPage(pages);
  }, [page, pages]);

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <Input
          value={q}
          onChange={(e) => setQ(e.target.value)}
          placeholder="Filter by URL…"
          className="h-8 max-w-xs text-xs"
        />
        <label className="flex items-center gap-2 text-[11px] text-muted-foreground">
          <Switch checked={gaps} onCheckedChange={setGaps} /> Only endpoints with gaps
        </label>
        <span className="text-[11px] text-muted-foreground">{explorer.data?.total ?? 0} endpoints</span>
      </div>
      {explorer.loading && !explorer.data ? (
        <Loading />
      ) : !(explorer.data?.items ?? []).length ? (
        <Empty>No endpoints match this filter.</Empty>
      ) : (
        <>
        <Card>
          <CardContent className="p-0">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Method</TableHead>
                  <TableHead>URL</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead>Gap</TableHead>
                  <TableHead>Parameters</TableHead>
                  <TableHead>DOM</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {(explorer.data?.items ?? []).map((e) => (
                  <TableRow key={e.id}>
                    <TableCell>
                      <Badge tone="info">{e.method}</Badge>
                    </TableCell>
                    <TableCell className="mono max-w-[30rem] truncate text-[11px] text-foreground">{e.url}</TableCell>
                    <TableCell className="text-[11px] text-muted-foreground">{e.status}</TableCell>
                    <TableCell>{e.gap ? <Badge tone="warn">gap</Badge> : <span className="text-[11px] text-muted-foreground">—</span>}</TableCell>
                    <TableCell className="text-[11px] text-muted-foreground">
                      {(e.parameters ?? []).map((p) => p.name).filter(Boolean).join(", ") || "—"}
                    </TableCell>
                    <TableCell className="text-[11px] text-muted-foreground">
                      {(e.dom ?? []).map((d) => d.sink).filter(Boolean).join(", ") || (e.dom_scheduled ? "scheduled" : "—")}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
        <Pagination page={page} pages={pages} pageSize={pageSize} total={total} start={(page - 1) * pageSize} setPage={setPage} setPageSize={setPageSize} />
        </>
      )}
    </div>
  );
}
