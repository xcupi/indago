import { Badge } from "@/components/ui/badge";
import { Card, CardContent } from "@/components/ui/card";
import { Code, Empty, Loading } from "@/components/ui/misc";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { useApi } from "@/lib/api";
import type { Coverage } from "@/lib/types";

/* Coverage ---------------------------------------------------------------- */

export function CoveragePanel({ scanId }: { scanId: string }) {
  const coverage = useApi<Coverage>(`/api/scans/${scanId}/coverage`, [], 5000);
  const data = coverage.data ?? {};
  const capabilities = data.capabilities ?? [];
  const entries = Object.entries(data).filter(([k]) => k !== "scan_id" && k !== "capabilities");

  return (
    <div className="space-y-3">
      <Card>
        <CardContent className="p-3">
          <p className="text-[11px] leading-relaxed text-muted-foreground">
            Coverage is what the engine actually exercised, not what it could run. A point skipped for
            CAPTCHA, incomplete evidence, no replayable verifier, an already-recorded bypass attempt, or
            429/503 backpressure is listed with that reason — it is never counted as clean.
          </p>
        </CardContent>
      </Card>
      {coverage.loading && !coverage.data ? (
        <Loading />
      ) : entries.length === 0 && capabilities.length === 0 ? (
        <Empty>No coverage data yet.</Empty>
      ) : (
        <>
          {capabilities.length > 0 && (
            <Card>
              <CardContent className="p-0">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Capability</TableHead>
                      <TableHead>Status</TableHead>
                      <TableHead>Tests</TableHead>
                      <TableHead>Completed</TableHead>
                      <TableHead>Skipped</TableHead>
                      <TableHead>Failed</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {capabilities.map((cap) => (
                      <TableRow key={cap.key}>
                        <TableCell>
                          <div className="text-xs text-foreground">{cap.label}</div>
                          {cap.note && <div className="mt-0.5 text-[10px] text-muted-foreground">{cap.note}</div>}
                        </TableCell>
                        <TableCell>
                          <Badge tone={cap.enabled ? "success" : "neutral"}>{cap.enabled ? "enabled" : "disabled"}</Badge>
                        </TableCell>
                        <TableCell className="text-xs text-muted-foreground">{cap.tests}</TableCell>
                        <TableCell className="text-xs text-muted-foreground">{cap.completed}</TableCell>
                        <TableCell className="text-xs text-muted-foreground">{cap.skipped}</TableCell>
                        <TableCell className="text-xs text-muted-foreground">{cap.failed}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </CardContent>
            </Card>
          )}
          {entries.length > 0 && (
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
              {entries.map(([key, value]) => (
                <div key={key} className="rounded-lg border border-border bg-muted p-3">
                  <div className="text-[11px] uppercase tracking-wide text-muted-foreground">{key.replaceAll("_", " ")}</div>
                  <div className="mt-1 text-sm text-foreground">
                    {typeof value === "object" ? (
                      <Code className="max-h-40">{JSON.stringify(value, null, 2)}</Code>
                    ) : (
                      String(value)
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}
        </>
      )}
    </div>
  );
}
