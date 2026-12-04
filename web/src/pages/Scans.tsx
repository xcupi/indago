import { useEffect, useMemo, useRef, useState } from "react";
import { ChevronDown, ChevronRight, Play, Plus, SlidersHorizontal, Trash2 } from "lucide-react";
import { PageTitle } from "@/components/Layout";
import { Pagination, usePagination } from "@/components/Pagination";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Dialog, DialogContent, DialogTrigger, Tooltip } from "@/components/ui/controls";
import { Field, Input, Textarea } from "@/components/ui/input";
import { Label } from "@/components/ui/input";
import { Switch } from "@/components/ui/controls";
import { StateBadge } from "@/components/ui/badge";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Alert, Empty, LoadError, Loading, Stat } from "@/components/ui/misc";
import { api, refreshAll, useApi } from "@/lib/api";
import type { AuthProfile, Capabilities, Project, Scan, Scope, Target } from "@/lib/types";
import { navigate } from "@/lib/router";
import { formatTime, shortId } from "@/lib/utils";
import { selectedProject, setSelectedProject } from "@/components/Layout";

const PROFILES = ["conservative", "balanced", "fast"];

function InfoTip({ text }: { text: string }) {
  return (
    <Tooltip label={text}>
      <button
        type="button"
        aria-label="More information"
        className="inline-flex size-4 items-center justify-center rounded-full border border-border text-[9px] font-semibold text-muted-foreground hover:bg-muted"
      >
        i
      </button>
    </Tooltip>
  );
}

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
  const targets = useApi<Target[]>(projectId ? `/api/projects/${projectId}/targets` : null, [projectId]);
  const authProfiles = useApi<AuthProfile[]>(projectId ? `/api/projects/${projectId}/auth-profiles` : null, [projectId]);
  // Server capabilities decide what the dialog can honestly offer: the built-in
  // OAST collaborator is opt-in at serve time, and a private (RFC 1918/ULA)
  // callback is a separate, server-wide default.
  const caps = useApi<Capabilities>("/api/capabilities");

  const [open, setOpen] = useState(Boolean(targetQuery));
  const [form, setForm] = useState({
    target_id: targetQuery,
    name: "",
    seeds: "",
    profile: "conservative",
    auth: "anonymous",
    authProfileId: "",
    authState: "",
    loginUrl: "",
    successUrl: "",
    loginUserSel: "",
    loginPassSel: "",
    loginSubmitSel: "",
    quick: false,
    maxDepth: 0,
    maxPages: 0,
    maxEndpoints: 0,
    maxCandidates: 0,
    candidateProfile: "standard",
    evasion: false,
    library: false,
    skipGlobal: true,
    skipStatic: true,
    skipReflectedXSS: false,
    skipDOMXSS: false,
    skipAccessControl: false,
    skipIDOR: false,
    skipInfoDisclosure: false,
    skipSSRF: false,
    skipCORS: false,
    skipOpenRedirect: false,
    skipGraphQL: false,
    skipCSRF: false,
    skipPrototypePollution: false,
    skipCachePoisoning: false,
    skipFileUpload: false,
    skipPathTraversal: false,
    skipSecurityHeaders: false,
    skipMethodTLS: false,
    skipWebSocket: false,
    skipHostHeader: false,
    skipJWT: false,
    openapiSpecURL: "",
    openapiSpecJSON: "",
    enableCommandInjection: false,
    enableSSTI: false,
    enableSQLi: false,
    enableNoSQLi: false,
    enableXXE: false,
    enableStoredXSS: false,
    allowPrivateOAST: false,
    skipWriteEndpoints: true,
    skipDownloadEndpoints: true,
    maxDOMXSSEndpoints: 25,
    rawQuery: "off",
    recon: "off",
    proxyPool: "",
    stopMode: "continue_all",
    stopN: 1,
    cfgDiscovery: 0,
    cfgHttp: 0,
    cfgBrowser: 0,
    cfgRate: 0,
  });
  const [error, setError] = useState("");
  const [projectScope, setProjectScope] = useState<Scope | null>(null);
  const [busy, setBusy] = useState<"create" | "start" | "">("");
  const [loginNote, setLoginNote] = useState("");
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [selected, setSelected] = useState<Record<string, boolean>>({});
  const [deleteTargets, setDeleteTargets] = useState<Scan[] | null>(null);
  const [bulkBusy, setBulkBusy] = useState(false);
  const [bulkNote, setBulkNote] = useState("");
  const [bulkErr, setBulkErr] = useState("");
  // Auto-scope is a convenience, never a silent widening: the switch is visible
  // and only merges THIS target host into the project's include list.
  const [autoScope, setAutoScope] = useState(true);
  // Default the OAST opt-in from the server once capabilities arrive, then let
  // the operator own it (a background refresh must not undo a toggle).
  const oastDefaulted = useRef(false);

  const filtered = useMemo(() => {
    const list = scans.data ?? [];
    return projectId ? list.filter((s) => s.project_id === projectId) : list;
  }, [scans.data, projectId]);

  useEffect(() => {
    let alive = true;
    if (!projectId) {
      setProjectScope(null);
      return;
    }
    Promise.all([
      api<Scope>(`/api/projects/${projectId}/scope`).catch(() => null),
      api<Project>(`/api/projects/${projectId}`).catch(() => null),
    ]).then(([sc, project]) => {
      if (!alive) return;
      setProjectScope(sc);
      if (project?.auth_state_path) {
        setForm((f) =>
          f.auth === "anonymous"
            ? { ...f, auth: "existing", authState: project.auth_state_path as string }
            : f,
        );
        setLoginNote("Using the project's saved login session.");
      }
    });
    return () => {
      alive = false;
    };
  }, [projectId]);

  useEffect(() => {
    if (oastDefaulted.current || !caps.data) return;
    oastDefaulted.current = true;
    setForm((f) => ({ ...f, allowPrivateOAST: Boolean(caps.data?.allow_private_oast) }));
  }, [caps.data]);

  const selectedTarget = (targets.data ?? []).find((t) => t.id === form.target_id);
  const selectedProfile = (authProfiles.data ?? []).find((p) => p.id === selectedTarget?.auth_profile_id);
  const targetHost = (() => {
    if (!selectedTarget) return "";
    try {
      return new URL(selectedTarget.base_url).hostname.toLowerCase();
    } catch {
      return "";
    }
  })();
  const wildcardHosts = (projectScope?.subdomain_only_hosts ?? []).map((h) => h.toLowerCase());
  const scopeCoversTarget = Boolean(
    targetHost &&
      (projectScope?.include_hosts?.some(
        (h) => targetHost === h.toLowerCase() || (projectScope.allow_subdomains && targetHost.endsWith("." + h.toLowerCase())),
      ) ||
        // A wildcard host authorizes strict subdomains only. The apex stays out
        // of scope, so "example.com" must not match a wildcard entry.
        wildcardHosts.some((w) => w !== "" && targetHost !== w && targetHost.endsWith("." + w))),
  );

  useEffect(() => {
    if (!selectedTarget) return;
    const profile = (authProfiles.data ?? []).find((p) => p.id === selectedTarget.auth_profile_id);
    if (profile?.state_path) {
      setForm((f) =>
        f.target_id === selectedTarget.id && (f.auth === "anonymous" || f.auth === "existing")
          ? { ...f, auth: "existing", authState: profile.state_path as string, authProfileId: profile.id }
          : f,
      );
      setLoginNote(`Using target auth session: ${profile.name}.`);
    }
  }, [selectedTarget, authProfiles.data]);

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

  async function create(start: boolean) {
    setError("");
    if (!projectId || !form.target_id) {
      setError("Pick a project and a target first.");
      return;
    }
    setBusy(start ? "start" : "create");
    try {
      // The scan can only ever test hosts the project scope includes, so a
      // target outside it would create a run that silently refuses every
      // request. Merging just this target's host (when the operator left the
      // switch on) preserves every other scope list verbatim.
      if (selectedTarget && !scopeCoversTarget && autoScope && targetHost) {
        const current = projectScope;
        const include = Array.from(new Set([...(current?.include_hosts ?? []), targetHost]));
        const scope = await api<Scope>(`/api/projects/${projectId}/scope`, {
          method: "PUT",
          body: {
            include_hosts: include,
            exclude_hosts: current?.exclude_hosts ?? [],
            include_path_prefixes: current?.include_path_prefixes ?? [],
            exclude_path_prefixes: current?.exclude_path_prefixes ?? [],
            allow_subdomains: Boolean(current?.allow_subdomains),
          },
        });
        setProjectScope(scope);
      }
      const body: Record<string, unknown> = {
        project_id: projectId,
        target_id: form.target_id,
        name: form.name || undefined,
        profile: form.profile,
        seed_urls: form.seeds
          .split(/[\n,]/)
          .map((s) => s.trim())
          .filter(Boolean),
        quick_scan: form.quick,
        max_depth: form.maxDepth,
        max_pages: form.maxPages,
        max_endpoints: form.maxEndpoints,
        candidate_profile: form.candidateProfile,
        enable_evasion: form.evasion,
        enable_xss_library: form.library,
        skip_global_injection: form.skipGlobal,
        skip_static_assets: form.skipStatic,
        skip_reflected_xss: form.skipReflectedXSS,
        skip_dom_xss: form.skipDOMXSS,
        skip_access_control: form.skipAccessControl,
        skip_idor: form.skipIDOR,
        skip_info_disclosure: form.skipInfoDisclosure,
        skip_ssrf: form.skipSSRF,
        skip_cors: form.skipCORS,
        skip_open_redirect: form.skipOpenRedirect,
        skip_graphql: form.skipGraphQL,
        skip_csrf: form.skipCSRF,
        skip_prototype_pollution: form.skipPrototypePollution,
        skip_cache_poisoning: form.skipCachePoisoning,
        skip_file_upload: form.skipFileUpload,
        skip_path_traversal: form.skipPathTraversal,
        skip_security_headers: form.skipSecurityHeaders,
        skip_method_tls: form.skipMethodTLS,
        skip_websocket: form.skipWebSocket,
        skip_host_header: form.skipHostHeader,
        skip_jwt: form.skipJWT,
        enable_command_injection: form.enableCommandInjection,
        enable_ssti: form.enableSSTI,
        enable_sqli: form.enableSQLi,
        enable_nosqli: form.enableNoSQLi,
        enable_xxe: form.enableXXE,
        enable_stored_xss: form.enableStoredXSS,
        allow_private_oast: form.allowPrivateOAST,
        skip_write_endpoints: form.skipWriteEndpoints,
        skip_download_endpoints: form.skipDownloadEndpoints,
        max_dom_xss_endpoints: form.maxDOMXSSEndpoints,
        raw_query_injection: form.rawQuery,
        recon_level: form.recon,
      };
      if (form.maxCandidates > 0) body.max_candidates = form.maxCandidates;
      const openapiURL = form.openapiSpecURL.trim();
      if (openapiURL) body.openapi_spec_url = openapiURL;
      const openapiJSON = form.openapiSpecJSON.trim();
      if (openapiJSON) body.openapi_spec_json = openapiJSON;
      const proxies = form.proxyPool
        .split(/[\n,]/)
        .map((s) => s.trim())
        .filter(Boolean);
      if (proxies.length) body.proxy_pool = proxies;
      if (form.stopMode !== "continue_all") {
        body.stop = {
          mode: form.stopMode,
          confirmed_limit: form.stopMode === "after_n_confirmed" ? form.stopN : 0,
        };
      }
      if (form.cfgDiscovery || form.cfgHttp || form.cfgBrowser || form.cfgRate) {
        body.config = {
          discovery_concurrency: form.cfgDiscovery,
          http_concurrency: form.cfgHttp,
          browser_concurrency: form.cfgBrowser,
          requests_per_second: form.cfgRate,
        };
      }
      if (form.auth !== "anonymous") {
        body.auth_mode = form.auth;
        if (form.authProfileId) body.auth_profile_id = form.authProfileId;
        if (form.auth === "existing") body.auth_state_path = form.authState;
        if (form.auth === "interactive" || form.auth === "mfa" || form.auth === "password") {
          body.login_url = form.loginUrl;
          body.success_url = form.successUrl;
          if (form.loginUserSel) body.login_username_selector = form.loginUserSel;
          if (form.loginPassSel) body.login_password_selector = form.loginPassSel;
          if (form.loginSubmitSel) body.login_submit_selector = form.loginSubmitSel;
        }
      }
      const scan = await api<Scan>("/api/scans", { method: "POST", body });
      let startError = "";
      if (start) {
        try {
          await api(`/api/scans/${scan.id}/start`, { method: "POST" });
        } catch (e) {
          // The scan was created even if starting it failed. Keep it visible
          // in the project and on its detail page so the operator can retry
          // instead of losing it behind the dialog.
          startError = (e as Error).message;
        }
      }
      // The project picker in the sidebar is global. Selecting the project
      // used here prevents the list from hiding the scan we just created.
      setSelectedProject(projectId);
      setOpen(false);
      refreshAll();
      navigate(`/scans/${scan.id}`);
      if (startError) window.alert(`Scan created, but starting it failed: ${startError}`);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy("");
    }
  }

  return (
    <div>
      <PageTitle
        title="Scans"
        subtitle={policy.data?.target_read_only ? "Stored scan history and evidence." : "One bounded run against one target scope. Progress and evidence are per scan."}
        actions={policy.data?.target_read_only === false ? (
          <Dialog open={open} onOpenChange={setOpen}>
            <DialogTrigger asChild>
              <Button size="sm">
                <Plus className="size-4" /> New scan
              </Button>
            </DialogTrigger>
            <DialogContent
              title="New scan"
              description="Scans are bounded by the project scope and the chosen profile."
              className="max-w-2xl"
            >
              <div className="grid max-h-[65vh] gap-3 overflow-y-auto pr-1 sm:grid-cols-2">
                <Field label="Project">
                  <select
                    className="h-9 rounded-md border border-border bg-card px-2 text-sm"
                    value={projectId}
                    onChange={(e) => {
                      setProjectId(e.target.value);
                      setForm({ ...form, target_id: "" });
                    }}
                  >
                    <option value="">Select…</option>
                    {(projects.data ?? []).map((p) => (
                      <option key={p.id} value={p.id}>
                        {p.name}
                      </option>
                    ))}
                  </select>
                </Field>
                <Field label="Target">
                  <select
                    className="h-9 rounded-md border border-border bg-card px-2 text-sm"
                    value={form.target_id}
                    onChange={(e) => setForm({ ...form, target_id: e.target.value })}
                  >
                    <option value="">Select…</option>
                    {(targets.data ?? []).map((t) => (
                      <option key={t.id} value={t.id}>
                        {t.name} — {t.base_url}
                      </option>
                    ))}
                  </select>
                </Field>
                {projectId ? (
                  <div className="sm:col-span-2 rounded-md border border-border bg-muted/30 p-2 text-[11px]">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-muted-foreground">
                        Scope:{" "}
                        {projectScope?.include_hosts?.length || wildcardHosts.length
                          ? [
                              projectScope?.include_hosts?.length
                                ? `${projectScope.include_hosts.join(", ")}${projectScope.allow_subdomains ? " (+ subdomains)" : ""}`
                                : "",
                              wildcardHosts.length ? `wildcard: ${wildcardHosts.join(", ")} (subdomains only, apex not in scope)` : "",
                            ]
                              .filter(Boolean)
                              .join(" · ")
                          : "no hosts — this scan would match nothing"}
                      </span>
                      <button className="text-emerald-700 underline dark:text-emerald-400" onClick={() => navigate(`/projects/${projectId}`)}>
                        edit scope
                      </button>
                    </div>
                    {selectedTarget && !scopeCoversTarget ? (
                      <div className="mt-1 space-y-1">
                        <p className="text-amber-700 dark:text-amber-400">
                          {targetHost} is not inside this project scope; the scan will refuse every request to it.
                        </p>
                        <label className="flex items-start gap-2 text-[11px] text-foreground">
                          <Switch checked={autoScope} onCheckedChange={setAutoScope} />
                          <span>
                            Auto-include {targetHost} in project scope before creating scan
                            <span className="block text-[10px] text-muted-foreground">
                              Adds only this host to include hosts; every other scope list is kept as-is.
                            </span>
                            {projectScope?.exclude_hosts?.some((h) => h.toLowerCase() === targetHost) ? (
                              <span className="block text-[10px] text-amber-700 dark:text-amber-400">
                                {targetHost} is also listed in exclude hosts — remove it there too, or the scope still denies it.
                              </span>
                            ) : null}
                          </span>
                        </label>
                      </div>
                    ) : null}
                  </div>
                ) : null}
                <Field label="Name" hint="Optional label shown in lists.">
                  <Input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />
                </Field>
                <Field label="Profile">
                  <select
                    className="h-9 rounded-md border border-border bg-card px-2 text-sm"
                    value={form.profile}
                    onChange={(e) => setForm({ ...form, profile: e.target.value })}
                  >
                    {PROFILES.map((p) => (
                      <option key={p}>{p}</option>
                    ))}
                  </select>
                </Field>
                <div className="sm:col-span-2">
                  <button
                    type="button"
                    onClick={() => setShowAdvanced((v) => !v)}
                    className="flex w-full items-center justify-between rounded-md border border-border bg-muted/30 px-3 py-2 text-left text-xs font-medium text-foreground hover:bg-muted/50"
                  >
                    <span className="flex items-center gap-2">
                      <SlidersHorizontal className="size-3.5 text-muted-foreground" />
                      Advanced options
                      <span className="text-[11px] font-normal text-muted-foreground">
                        (optional — defaults are automatic)
                      </span>
                    </span>
                    {showAdvanced ? (
                      <ChevronDown className="size-4 text-muted-foreground" />
                    ) : (
                      <ChevronRight className="size-4 text-muted-foreground" />
                    )}
                  </button>
                </div>
                {showAdvanced ? (
                  <>
                <Field label="Seeds" hint="One URL per line. Empty uses the target base URL." className="sm:col-span-2">
                  <Textarea
                    rows={2}
                    value={form.seeds}
                    onChange={(e) => setForm({ ...form, seeds: e.target.value })}
                    placeholder={"https://app.example.com/"}
                  />
                </Field>
                <div className="sm:col-span-2 rounded-md border border-border bg-muted/30 px-3 py-2 text-[11px]">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-muted-foreground">Authentication</span>
                    <span className="mono text-foreground">
                      {selectedProfile ? selectedProfile.name : form.auth === "existing" ? "project fallback session" : "anonymous"}
                    </span>
                  </div>
                  <p className="mt-1 text-muted-foreground">
                    Inherited from the selected target (or the project fallback when the target has none).
                    Change it on the project page: Targets → Login. A scan does not need another auth mode.
                  </p>
                  {selectedProfile && !selectedProfile.state_path ? (
                    <p className="mt-1 text-amber-700 dark:text-amber-400">
                      This profile has no saved session yet. Re-login it on the project page before starting.
                    </p>
                  ) : null}
                  {loginNote ? <p className="mt-1 text-emerald-700 dark:text-emerald-400">{loginNote}</p> : null}
                </div>
                <Field label="Candidate profile">
                  <select
                    className="h-9 rounded-md border border-border bg-card px-2 text-sm"
                    value={form.candidateProfile}
                    onChange={(e) => setForm({ ...form, candidateProfile: e.target.value })}
                  >
                    {["minimal", "standard", "thorough"].map((p) => (
                      <option key={p}>{p}</option>
                    ))}
                  </select>
                </Field>
                <Field label="Raw query injection">
                  <select
                    className="h-9 rounded-md border border-border bg-card px-2 text-sm"
                    value={form.rawQuery}
                    onChange={(e) => setForm({ ...form, rawQuery: e.target.value })}
                  >
                    {["off", "auto", "always"].map((p) => (
                      <option key={p}>{p}</option>
                    ))}
                  </select>
                </Field>
                <Field
                  label="Recon level"
                  hint="standard reads security.txt / OpenID / OpenAPI documents; aggressive also queries the Wayback index (the target host is sent to archive.org)."
                >
                  <select
                    className="h-9 rounded-md border border-border bg-card px-2 text-sm"
                    value={form.recon}
                    onChange={(e) => setForm({ ...form, recon: e.target.value })}
                  >
                    {["off", "safe", "standard", "aggressive"].map((p) => (
                      <option key={p}>{p}</option>
                    ))}
                  </select>
                </Field>
                <Field
                  label="OpenAPI / Swagger URL"
                  hint="Optional. Fetched once with a read-only GET through the scope-enforcing engine; must be in scope."
                  className="sm:col-span-2"
                >
                  <Input
                    value={form.openapiSpecURL}
                    onChange={(e) => setForm({ ...form, openapiSpecURL: e.target.value })}
                    placeholder="https://target.example/openapi.yaml"
                  />
                </Field>
                <Field
                  label="Inline OpenAPI / Swagger spec (JSON or YAML)"
                  hint="Optional. Paste an OpenAPI 3.x or Swagger 2.0 document in JSON or YAML; its declared endpoints are registered for discovery."
                  className="sm:col-span-2"
                >
                  <Textarea
                    rows={3}
                    value={form.openapiSpecJSON}
                    onChange={(e) => setForm({ ...form, openapiSpecJSON: e.target.value })}
                    placeholder={'openapi: 3.0.0\npaths:\n  /api/items:\n    get: {}'}
                  />
                </Field>
                <div className="grid grid-cols-3 gap-2 sm:col-span-2">
                  <div className="flex flex-col gap-1.5">
                    <div className="flex items-center gap-1">
                      <Label>Max depth</Label>
                      <InfoTip text="How many link hops discovery follows from the seed. 0 = profile default; 1 = seed plus links on it; 3 = up to three hops. Example: /app → /app/admin (depth 1) → /app/admin/users (depth 2)." />
                    </div>
                    <Input type="number" value={form.maxDepth} onChange={(e) => setForm({ ...form, maxDepth: Number(e.target.value) })} />
                  </div>
                  <div className="flex flex-col gap-1.5">
                    <div className="flex items-center gap-1">
                      <Label>Max pages</Label>
                      <InfoTip text="Maximum HTML pages the crawler may fetch. 0 = profile default. Example: 50 stops after 50 pages, which keeps a large site bounded; 200 is a broader crawl." />
                    </div>
                    <Input type="number" value={form.maxPages} onChange={(e) => setForm({ ...form, maxPages: Number(e.target.value) })} />
                  </div>
                  <div className="flex flex-col gap-1.5">
                    <div className="flex items-center gap-1">
                      <Label>Max endpoints</Label>
                      <InfoTip text="Maximum discovered endpoints kept for testing. 0 = profile default. Example: 100 caps the job list on a huge application; raise it when you need wider coverage." />
                    </div>
                    <Input type="number" value={form.maxEndpoints} onChange={(e) => setForm({ ...form, maxEndpoints: Number(e.target.value) })} />
                  </div>
                </div>
                <label className="flex items-center gap-2 text-xs text-foreground">
                  <Switch checked={form.quick} onCheckedChange={(v) => setForm({ ...form, quick: v })} />
                  Quick scan (seeds only)
                </label>
                <label className="flex items-center gap-2 text-xs text-foreground">
                  <Switch checked={form.evasion} onCheckedChange={(v) => setForm({ ...form, evasion: v })} />
                  Eager evasion pack
                </label>
                <div className="rounded-md border border-border bg-muted/30 p-2 sm:col-span-2">
                  <div className="mb-1 text-[10px] uppercase tracking-wide text-muted-foreground">Attack capabilities</div>
                  <p className="mb-2 text-[10px] text-muted-foreground">
                    Unchecked means the engine is skipped. Discovery still runs; the other selected engines keep working.
                  </p>
                  <div className="grid gap-2 sm:grid-cols-2">
                    {[
                      ["skipReflectedXSS", "Reflected XSS"],
                      ["skipDOMXSS", "DOM XSS + client redirect"],
                      ["skipAccessControl", "Access control"],
                      ["skipIDOR", "IDOR"],
                      ["skipInfoDisclosure", "Information disclosure"],
                      ["skipSSRF", "SSRF"],
                      ["skipCORS", "CORS"],
                      ["skipOpenRedirect", "Open redirect"],
                      ["skipGraphQL", "GraphQL"],
                      ["skipCSRF", "CSRF"],
                      ["skipPrototypePollution", "Prototype pollution"],
                      ["skipCachePoisoning", "Cache poisoning"],
                      ["skipFileUpload", "File upload"],
                      ["skipPathTraversal", "Path traversal / LFI"],
                      ["skipSecurityHeaders", "Security headers"],
                      ["skipMethodTLS", "Method / TLS"],
                      ["skipWebSocket", "WebSocket"],
                      ["skipHostHeader", "Host header"],
                      ["skipJWT", "JWT hygiene"],
                    ].map(([key, label]) => (
                      <label key={key} className="flex items-center gap-2 text-xs text-foreground">
                        <Switch
                          checked={!Boolean(form[key as keyof typeof form])}
                          onCheckedChange={(v) => setForm({ ...form, [key]: !v })}
                        />
                        {label}
                      </label>
                    ))}
                  </div>
                  <label className="mt-2 flex items-start gap-2 border-t border-border pt-2 text-xs text-foreground">
                    <Switch
                      checked={form.enableCommandInjection}
                      onCheckedChange={(v) => setForm({ ...form, enableCommandInjection: v })}
                    />
                    <span>
                      OS command injection (opt-in)
                      <span className="block text-[10px] text-muted-foreground">
                        Sends harmless arithmetic echo markers; needs state-changing permission for form endpoints.
                      </span>
                    </span>
                  </label>
                  <label className="mt-2 flex items-start gap-2 border-t border-border pt-2 text-xs text-foreground">
                    <Switch
                      checked={form.enableSSTI}
                      onCheckedChange={(v) => setForm({ ...form, enableSSTI: v })}
                    />
                    <span>
                      Server-side template injection (opt-in)
                      <span className="block text-[10px] text-muted-foreground">
                        Sends harmless arithmetic template expressions; confirms two independent evaluations.
                      </span>
                    </span>
                  </label>
                  <label className="mt-2 flex items-start gap-2 border-t border-border pt-2 text-xs text-foreground">
                    <Switch
                      checked={form.enableSQLi}
                      onCheckedChange={(v) => setForm({ ...form, enableSQLi: v })}
                    />
                    <span>
                      SQL injection (opt-in)
                      <span className="block text-[10px] text-muted-foreground">
                        Sends quote-breaking probes and boolean true/false pairs; confirmed by the database's own error
                        signature, never a computed marker.
                      </span>
                    </span>
                  </label>
                  <label className="mt-2 flex items-start gap-2 border-t border-border pt-2 text-xs text-foreground">
                    <Switch
                      checked={form.enableNoSQLi}
                      onCheckedChange={(v) => setForm({ ...form, enableNoSQLi: v })}
                    />
                    <span>
                      NoSQL injection (opt-in)
                      <span className="block text-[10px] text-muted-foreground">
                        Checks GET query parameters. JSON request bodies on write methods are only tested when the server
                        allows state-changing requests and this scan includes write-like endpoints.
                      </span>
                    </span>
                  </label>
                  <label className="mt-2 flex items-start gap-2 border-t border-border pt-2 text-xs text-foreground">
                    <Switch
                      checked={form.enableXXE}
                      onCheckedChange={(v) => setForm({ ...form, enableXXE: v })}
                    />
                    <span>
                      XML external entity (opt-in)
                      <span className="block text-[10px] text-muted-foreground">
                        Only observed XML request bodies; requires an XML endpoint and a callback.
                      </span>
                    </span>
                  </label>
                  <label className="mt-2 flex items-start gap-2 border-t border-border pt-2 text-xs text-foreground">
                    <Switch
                      checked={form.enableStoredXSS}
                      onCheckedChange={(v) => setForm({ ...form, enableStoredXSS: v })}
                    />
                    <span>
                      Stored XSS (opt-in)
                      <span className="block text-[10px] text-muted-foreground">
                        Submits benign canary payloads to state-changing forms and checks subsequent pages for stored execution.
                      </span>
                    </span>
                  </label>
                  <div className="mt-2 rounded-md border border-border bg-background/40 p-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-[10px] uppercase tracking-wide text-muted-foreground">OAST collaborator</span>
                      <span
                        className={
                          caps.data?.oast_enabled
                            ? "text-[10px] text-emerald-700 dark:text-emerald-400"
                            : "text-[10px] text-muted-foreground"
                        }
                      >
                        {caps.data?.oast_enabled ? "active" : "off"}
                      </span>
                    </div>
                    {caps.data?.oast_enabled ? (
                      <p className="mt-1 text-[10px] text-emerald-700 dark:text-emerald-400">
                        Built-in OAST collaborator active — SSRF/XXE/CMDi/Stored XSS callbacks wired automatically
                        {caps.data?.oast_callback_url ? ` (${caps.data.oast_callback_url})` : ""}.
                      </p>
                    ) : (
                      <p className="mt-1 text-[10px] text-muted-foreground">
                        No collaborator on this server: start{" "}
                        <span className="mono">indago serve -oast-addr …</span> to confirm blind SSRF/XXE/CMDi by
                        callback. Without it those engines only use in-band evidence.
                      </p>
                    )}
                    <label className="mt-2 flex items-start gap-2 border-t border-border pt-2 text-xs text-foreground">
                      <Switch
                        checked={form.allowPrivateOAST}
                        onCheckedChange={(v) => setForm({ ...form, allowPrivateOAST: v })}
                      />
                      <span>
                        Allow private OAST (RFC 1918 lab)
                        <span className="block text-[10px] text-muted-foreground">
                          Lets this scan use a collaborator on a private lab address (e.g. 192.168.103.1). Loopback,
                          link-local/metadata and CGNAT callbacks stay refused.
                        </span>
                      </span>
                    </label>
                  </div>
                  <label className="mt-2 flex items-start gap-2 border-t border-border pt-2 text-xs text-foreground">
                    <Switch
                      checked={form.skipWriteEndpoints}
                      onCheckedChange={(v) => setForm({ ...form, skipWriteEndpoints: v })}
                    />
                    <span>
                      Skip write-like endpoints (store/update/delete/upload, POST forms)
                      <span className="block text-[10px] text-muted-foreground">
                        Keeps XSS probes from creating or changing records. Uncheck only when you intend to test writes.
                      </span>
                    </span>
                  </label>
                  <label className="mt-1 flex items-start gap-2 text-xs text-foreground">
                    <Switch
                      checked={form.skipDownloadEndpoints}
                      onCheckedChange={(v) => setForm({ ...form, skipDownloadEndpoints: v })}
                    />
                    <span>
                      Skip export/download endpoints
                      <span className="block text-[10px] text-muted-foreground">
                        Avoids large file routes that can stall a worker until timeout.
                      </span>
                    </span>
                  </label>
                </div>
                <label className="flex items-center gap-2 text-xs text-foreground">
                  <Switch checked={form.library} onCheckedChange={(v) => setForm({ ...form, library: v })} />
                  XSS payload library (PortSwigger families)
                </label>
                <p className="text-[10px] text-muted-foreground">
                  Adds the cheat-sheet families the canonical planner does not carry. Only vectors whose context and
                  required characters match the reflection are sent; the profile still caps the total.
                </p>
                <label className="flex items-center gap-2 text-xs text-foreground">
                  <Switch checked={form.skipGlobal} onCheckedChange={(v) => setForm({ ...form, skipGlobal: v })} />
                  Skip header/cookie injection points
                </label>
                <p className="text-[10px] text-muted-foreground">
                  Header and cookie probes are useful on small apps but often trigger WAF/CAPTCHA noise on large sites.
                  Off by default for the quiet query/form-first plan.
                </p>
                <label className="flex items-center gap-2 text-xs text-foreground">
                  <Switch checked={form.skipStatic} onCheckedChange={(v) => setForm({ ...form, skipStatic: v })} />
                  Skip static assets
                </label>
                <p className="text-[10px] text-muted-foreground">
                  Drops crawler/browser-discovered CSS, JS, images and fonts before they become test endpoints.
                </p>
                <div className="flex flex-col gap-1.5">
                  <div className="flex items-center gap-1">
                    <Label>Max candidates</Label>
                    <InfoTip text="Maximum payload candidates sent per injection point. 0 = profile cap. Example: 5 sends at most five variants for one parameter; lower it for noisy apps, raise it for a WAF that blocks the first few." />
                  </div>
                  <Input
                    type="number"
                    min={0}
                    value={form.maxCandidates}
                    onChange={(e) => setForm({ ...form, maxCandidates: Number(e.target.value) })}
                  />
                  <p className="text-[11px] text-muted-foreground">0 = profile cap.</p>
                </div>
                <Field label="Max DOM endpoints" hint="Caps pages that receive the per-source DOM probe set. 0 = default 25.">
                  <Input type="number" min={0} value={form.maxDOMXSSEndpoints} onChange={(e) => setForm({ ...form, maxDOMXSSEndpoints: Number(e.target.value) })} />
                </Field>
                <Field label="Stop policy">
                  <select
                    className="h-9 rounded-md border border-border bg-card px-2 text-sm"
                    value={form.stopMode}
                    onChange={(e) => setForm({ ...form, stopMode: e.target.value })}
                  >
                    <option value="continue_all">continue after confirmations</option>
                    <option value="first_confirmed">stop at the first confirmed</option>
                    <option value="after_n_confirmed">stop after N confirmed</option>
                    <option value="pause_and_ask">pause and ask</option>
                  </select>
                </Field>
                {form.stopMode === "after_n_confirmed" ? (
                  <Field label="Confirmed limit (N)">
                    <Input
                      type="number"
                      min={1}
                      value={form.stopN}
                      onChange={(e) => setForm({ ...form, stopN: Number(e.target.value) })}
                    />
                  </Field>
                ) : null}
                <Field
                  label="Proxy pool"
                  hint={caps.data?.browser_enabled ? "Available on HTTP-only servers. Chromium uses the local scope proxy." : "One proxy URL per line; round-robin, direct when empty."}
                  className="sm:col-span-2"
                >
                  <Textarea
                    rows={2}
                    disabled={caps.data?.browser_enabled}
                    placeholder={"http://127.0.0.1:8080\nsocks5://127.0.0.1:1080"}
                    value={form.proxyPool}
                    onChange={(e) => setForm({ ...form, proxyPool: e.target.value })}
                  />
                </Field>
                <div className="grid grid-cols-4 gap-2 sm:col-span-2">
                  <Field label="Discovery conc." hint="0 = profile.">
                    <Input
                      type="number"
                      min={0}
                      value={form.cfgDiscovery}
                      onChange={(e) => setForm({ ...form, cfgDiscovery: Number(e.target.value) })}
                    />
                  </Field>
                  <Field label="HTTP conc.">
                    <Input
                      type="number"
                      min={0}
                      value={form.cfgHttp}
                      onChange={(e) => setForm({ ...form, cfgHttp: Number(e.target.value) })}
                    />
                  </Field>
                  <Field label="Browser conc.">
                    <Input
                      type="number"
                      min={0}
                      value={form.cfgBrowser}
                      onChange={(e) => setForm({ ...form, cfgBrowser: Number(e.target.value) })}
                    />
                  </Field>
                  <Field label="Req/sec">
                    <Input
                      type="number"
                      min={0}
                      step="0.5"
                      value={form.cfgRate}
                      onChange={(e) => setForm({ ...form, cfgRate: Number(e.target.value) })}
                    />
                  </Field>
                </div>
                  </>
                ) : null}
              </div>
              {error ? <Alert>{error}</Alert> : null}
              <div className="flex items-center justify-between gap-2">
                <p className="text-[10px] text-muted-foreground">
                  State-changing probes (stored XSS, role writes) require the server's{" "}
                  <span className="mono">-allow-state-changing</span>.
                </p>
                <div className="flex gap-2">
                  <Button variant="ghost" size="sm" onClick={() => setOpen(false)}>
                    Cancel
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={Boolean(busy)}
                    onClick={() => create(false)}
                  >
                    {busy === "create" ? "Creating…" : "Create"}
                  </Button>
                  <Button size="sm" disabled={Boolean(busy)} onClick={() => create(true)}>
                    <Play className="size-4" /> {busy === "start" ? "Starting…" : "Create & scan"}
                  </Button>
                </div>
              </div>
            </DialogContent>
          </Dialog>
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
