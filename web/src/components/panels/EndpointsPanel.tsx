import { Badge } from "@/components/ui/badge";
import { Card, CardContent } from "@/components/ui/card";
import { Empty, Loading } from "@/components/ui/misc";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { useApi } from "@/lib/api";
import type { EndpointRow } from "@/lib/types";
import { Pagination, usePagination } from "@/components/Pagination";

/* Endpoints --------------------------------------------------------------- */

export function EndpointsPanel({ scanId }: { scanId: string }) {
  const endpoints = useApi<EndpointRow[]>(`/api/scans/${scanId}/endpoints`, [], 5000);
  const items = endpoints.data ?? [];
  const paged = usePagination(items);
  if (endpoints.loading && !endpoints.data) return <Loading />;
  if (!items.length) return <Empty>No endpoints discovered yet.</Empty>;
  return (
    <Card>
      <CardContent className="p-0">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Method</TableHead>
              <TableHead>URL</TableHead>
              <TableHead>Parameters</TableHead>
              <TableHead>Type</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {paged.rows.map((e) => (
              <TableRow key={e.id}>
                <TableCell>
                  <Badge tone="info">{e.method}</Badge>
                </TableCell>
                <TableCell className="mono max-w-[36rem] truncate text-[11px] text-foreground">{e.url}</TableCell>
                <TableCell className="text-xs text-muted-foreground">
                  {(e.parameters ?? []).map((p) => p.name).join(", ") || "—"}
                </TableCell>
                <TableCell className="mono text-[11px] text-muted-foreground">{e.content_type ?? "—"}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </CardContent>
      <Pagination {...paged} />
    </Card>
  );
}
