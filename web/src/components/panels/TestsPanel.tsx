import { useEffect, useMemo, useState } from "react";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent } from "@/components/ui/card";
import { Empty, Loading } from "@/components/ui/misc";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { useApi } from "@/lib/api";
import type { TestRow } from "@/lib/types";
import { formatTime } from "@/lib/utils";
import { Pagination, usePagination } from "@/components/Pagination";

/* Tests ------------------------------------------------------------------- */

interface TestsResponse {
  total: number;
  limit: number;
  offset: number;
  items: TestRow[];
}

export function TestsPanel({ scanId }: { scanId: string }) {
  const tests = useApi<TestsResponse>(`/api/scans/${scanId}/tests?limit=500`, [], 5000);
  const rows = tests.data?.items ?? [];
  const [filter, setFilter] = useState("");
  const visible = useMemo(() => rows.filter((t) => !filter || t.vuln_class === filter), [rows, filter]);
  const classes = useMemo(() => Array.from(new Set(rows.map((t) => t.vuln_class))).sort(), [rows]);
  const paged = usePagination(visible);
  useEffect(() => {
    paged.setPage(1);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [filter]);

  if (tests.loading && !tests.data) return <Loading />;
  if (!rows.length) return <Empty>No test cases recorded yet.</Empty>;
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-1.5">
        <button
          onClick={() => setFilter("")}
          className={`rounded-md border px-2.5 py-1 text-[11px] ${
            filter === "" ? "border-emerald-700 bg-emerald-950/50 text-emerald-300" : "border-zinc-800 text-zinc-400"
          }`}
        >
          all ({rows.length})
        </button>
        {classes.map((c) => (
          <button
            key={c}
            onClick={() => setFilter(c)}
            className={`rounded-md border px-2.5 py-1 text-[11px] ${
              filter === c ? "border-emerald-700 bg-emerald-950/50 text-emerald-300" : "border-zinc-800 text-zinc-400"
            }`}
          >
            {c} ({rows.filter((t) => t.vuln_class === c).length})
          </button>
        ))}
        {tests.data && tests.data.total > rows.length ? (
          <span className="text-[11px] text-zinc-500">
            showing {rows.length} of {tests.data.total}
          </span>
        ) : null}
      </div>
      <Card>
        <CardContent className="p-0">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Class</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>URL</TableHead>
                <TableHead>Note</TableHead>
                <TableHead>Finished</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {paged.rows.map((t) => (
                <TableRow key={t.id}>
                  <TableCell>
                    <Badge tone="violet">{t.vuln_class}</Badge>
                  </TableCell>
                  <TableCell className="text-xs text-foreground">{t.outcome ?? t.status}</TableCell>
                  <TableCell className="mono max-w-[26rem] truncate text-[11px] text-muted-foreground">
                    {t.method ? `${t.method} ` : ""}
                    {t.url ?? "—"}
                  </TableCell>
                  <TableCell className="max-w-[24rem] truncate text-[11px] text-muted-foreground">{t.note ?? "—"}</TableCell>
                  <TableCell className="text-[11px] text-muted-foreground">{formatTime(t.finished_at ?? t.started_at)}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </CardContent>
      </Card>
      <Pagination {...paged} />
    </div>
  );
}
