import { Card, CardContent } from "@/components/ui/card";
import { Empty, Loading } from "@/components/ui/misc";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { useApi } from "@/lib/api";

/* IDOR candidates ---------------------------------------------------------- */

interface IDORCandidate {
  value: string;
  shape: string;
  origin?: { source?: string; url?: string } | string;
  observed_count?: number;
}

interface IDORResponse {
  scan_id: string;
  candidates: IDORCandidate[];
  total: number;
  note?: string;
}

export function IDORPanel({ scanId }: { scanId: string }) {
  const candidates = useApi<IDORResponse>(`/api/scans/${scanId}/idor/candidates`);
  if (candidates.loading && !candidates.data) return <Loading />;
  const list = candidates.data?.candidates ?? [];
  return (
    <div className="space-y-3">
      {candidates.data?.note ? <p className="text-[11px] text-muted-foreground">{candidates.data.note}</p> : null}
      {list.length === 0 ? (
        <Empty>No harvested object identifiers for this scan.</Empty>
      ) : (
        <Card>
          <CardContent className="p-0">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Value</TableHead>
                  <TableHead>Shape</TableHead>
                  <TableHead>Origin</TableHead>
                  <TableHead>Seen</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {list.map((c, i) => (
                  <TableRow key={`${c.value}-${i}`}>
                    <TableCell className="mono text-[11px] text-foreground">{c.value}</TableCell>
                    <TableCell className="text-[11px] text-muted-foreground">{c.shape}</TableCell>
                    <TableCell className="max-w-[26rem] truncate text-[11px] text-muted-foreground">
                      {typeof c.origin === "string" ? c.origin : c.origin?.url ?? c.origin?.source ?? "—"}
                    </TableCell>
                    <TableCell className="tabular-nums text-xs text-muted-foreground">{c.observed_count ?? 1}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
