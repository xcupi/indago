import { useEffect, useRef, useState } from "react";
import { ChevronDown, ChevronRight, FlaskConical, Play, Plus, SlidersHorizontal } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogTrigger, Switch, Tooltip } from "@/components/ui/controls";
import { Field, Input, Label, Textarea } from "@/components/ui/input";
import { Alert } from "@/components/ui/misc";
import { setSelectedProject } from "@/components/Layout";
import { api, refreshAll, useApi } from "@/lib/api";
import type { AuthProfile, Capabilities, Project, Scan, Scope, Target } from "@/lib/types";
import { navigate } from "@/lib/router";

const PROFILES = ["conservative", "balanced", "fast"];

const SELECT_CLASS = "h-9 rounded-md border border-border bg-card px-2 text-sm";

// Engine switches are stored as skip_* flags (true = engine skipped) but shown
// as "enabled" toggles, so the UI inverts them.
const SKIP_ENGINES = [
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
] as const;

function initialForm(targetId: string) {
  return {
    target_id: targetId,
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
    // Expert / lab options. Every default here is omitted from the POST body.
    allowInsecureTLS: false,
    randomizeTLS: false,
    idorCandidates: "",
    idorEnumerate: false,
    idorEnumerateN: 0,
    enableRoleParam: false,
    enableAccessControlPages: false,
    enableRoleWrite: false,
    enableAdminStepProbe: false,
    enableObjectFamilyProbe: false,
    ssrfCallbackURL: "",
    ssrfCallbackPollURL: "",
    xxeCallbackURL: "",
    xxeCallbackPollURL: "",
    xxeBodyURL: "",
    xxeBody: "",
    cmdiCallbackURL: "",
    cmdiCallbackPollURL: "",
  };
}

type ScanForm = ReturnType<typeof initialForm>;
type BoolKey = { [K in keyof ScanForm]: ScanForm[K] extends boolean ? K : never }[keyof ScanForm];
type StringKey = { [K in keyof ScanForm]: ScanForm[K] extends string ? K : never }[keyof ScanForm];

function splitList(value: string): string[] {
  return value
    .split(/[\n,]/)
    .map((s) => s.trim())
    .filter(Boolean);
}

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

/** A switch with a title and a small explanatory line underneath. */
function OptIn({
  checked,
  onChange,
  title,
  children,
  className = "mt-2 flex items-start gap-2 border-t border-border pt-2 text-xs text-foreground",
}: {
  checked: boolean;
  onChange: (v: boolean) => void;
  title: string;
  children?: React.ReactNode;
  className?: string;
}) {
  return (
    <label className={className}>
      <Switch checked={checked} onCheckedChange={onChange} />
      <span>
        {title}
        {children ? <span className="block text-[10px] text-muted-foreground">{children}</span> : null}
      </span>
    </label>
  );
}

/** Collapsible section header used for both Advanced and Expert disclosures. */
function Disclosure({
  open,
  onToggle,
  icon,
  title,
  note,
  controls,
}: {
  open: boolean;
  onToggle: () => void;
  icon: React.ReactNode;
  title: string;
  note: string;
  controls?: string;
}) {
  return (
    <button
      type="button"
      onClick={onToggle}
      aria-expanded={open}
      aria-controls={controls}
      className="flex w-full items-center justify-between rounded-md border border-border bg-muted/30 px-3 py-2 text-left text-xs font-medium text-foreground hover:bg-muted/50"
    >
      <span className="flex items-center gap-2">
        {icon}
        {title}
        <span className="text-[11px] font-normal text-muted-foreground">{note}</span>
      </span>
      {open ? (
        <ChevronDown className="size-4 text-muted-foreground" />
      ) : (
        <ChevronRight className="size-4 text-muted-foreground" />
      )}
    </button>
  );
}

export interface NewScanDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** Project the dialog creates the scan in (shared with the page filter). */
  projectId: string;
  onProjectChange: (projectId: string) => void;
  projects: Project[];
  /** Target preselected from the `?target=` hash query, if any. */
  initialTargetId?: string;
}

export default function NewScanDialog({
  open,
  onOpenChange,
  projectId,
  onProjectChange,
  projects,
  initialTargetId = "",
}: NewScanDialogProps) {
  const targets = useApi<Target[]>(projectId ? `/api/projects/${projectId}/targets` : null, [projectId]);
  const authProfiles = useApi<AuthProfile[]>(projectId ? `/api/projects/${projectId}/auth-profiles` : null, [projectId]);
  // Server capabilities decide what the dialog can honestly offer: the built-in
  // OAST collaborator is opt-in at serve time, and a private (RFC 1918/ULA)
  // callback is a separate, server-wide default.
  const caps = useApi<Capabilities>("/api/capabilities");

  const [form, setForm] = useState(() => initialForm(initialTargetId));
  const [error, setError] = useState("");
  const [projectScope, setProjectScope] = useState<Scope | null>(null);
  const [busy, setBusy] = useState<"create" | "start" | "">("");
  const [loginNote, setLoginNote] = useState("");
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [showExpert, setShowExpert] = useState(false);
  // Auto-scope is a convenience, never a silent widening: the switch is visible
  // and only merges THIS target host into the project's include list.
  const [autoScope, setAutoScope] = useState(true);
  // Default the OAST opt-in from the server once capabilities arrive, then let
  // the operator own it (a background refresh must not undo a toggle).
  const oastDefaulted = useRef(false);

  const set = <K extends keyof ScanForm>(key: K, value: ScanForm[K]) => setForm((f) => ({ ...f, [key]: value }));
  const bind = (key: BoolKey) => ({ checked: form[key], onChange: (v: boolean) => set(key, v) });
  const text = (key: StringKey) => ({
    value: form[key],
    onChange: (e: React.ChangeEvent<HTMLInputElement | HTMLTextAreaElement>) => set(key, e.target.value),
  });
  const num = (key: "maxDepth" | "maxPages" | "maxEndpoints" | "maxCandidates" | "maxDOMXSSEndpoints" | "stopN" | "cfgDiscovery" | "cfgHttp" | "cfgBrowser" | "cfgRate" | "idorEnumerateN") => ({
    type: "number",
    value: form[key],
    onChange: (e: React.ChangeEvent<HTMLInputElement>) => set(key, Number(e.target.value)),
  });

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
          f.auth === "anonymous" ? { ...f, auth: "existing", authState: project.auth_state_path as string } : f,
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

  /** Adds the expert/lab options, omitting every default so payloads stay clean. */
  function addExpertOptions(body: Record<string, unknown>) {
    const flags: [string, boolean][] = [
      ["allow_insecure_tls", form.allowInsecureTLS],
      ["randomize_tls_fingerprint", form.randomizeTLS],
      ["idor_enumerate", form.idorEnumerate],
      ["enable_role_param", form.enableRoleParam],
      ["enable_access_control_pages", form.enableAccessControlPages],
      ["enable_role_write", form.enableRoleWrite],
      ["enable_admin_step_probe", form.enableAdminStepProbe],
      ["enable_object_family_probe", form.enableObjectFamilyProbe],
    ];
    for (const [key, on] of flags) if (on) body[key] = true;
    const idor = splitList(form.idorCandidates);
    if (idor.length) body.idor_candidates = idor;
    if (form.idorEnumerate && form.idorEnumerateN > 0) body.idor_enumerate_n = Math.floor(form.idorEnumerateN);
    const strings: [string, string][] = [
      ["ssrf_callback_url", form.ssrfCallbackURL],
      ["ssrf_callback_poll_url", form.ssrfCallbackPollURL],
      ["xxe_callback_url", form.xxeCallbackURL],
      ["xxe_callback_poll_url", form.xxeCallbackPollURL],
      ["xxe_body_url", form.xxeBodyURL],
      ["command_injection_callback_url", form.cmdiCallbackURL],
      ["command_injection_callback_poll_url", form.cmdiCallbackPollURL],
    ];
    for (const [key, value] of strings) {
      const v = value.trim();
      if (v) body[key] = v;
    }
    // The XML body is sent verbatim (whitespace may matter to the parser);
    // only an all-blank value is treated as unset.
    if (form.xxeBody.trim()) body.xxe_body = form.xxeBody;
  }

  async function create(start: boolean) {
    setError("");
    if (!projectId || !form.target_id) {
      setError("Pick a project and a target first.");
      return;
    }
    const proxies = splitList(form.proxyPool);
    if (form.randomizeTLS && proxies.length) {
      // The server rejects this combination (a proxied connection never uses
      // the custom TLS dialer); say so before creating anything.
      setError("Randomize TLS fingerprint cannot be combined with a proxy pool. Clear one of them.");
      return;
    }
    if (form.idorEnumerate && (form.idorEnumerateN < 0 || form.idorEnumerateN > 10)) {
      // Mirrors validateIDOREnumeration (idor.MaxEnumerationNeighbours = 10).
      setError("IDOR enumeration neighbours must be between 0 and 10 (0 = engine default 5).");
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
        seed_urls: splitList(form.seeds),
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
      if (proxies.length) body.proxy_pool = proxies;
      addExpertOptions(body);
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
      onOpenChange(false);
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
    <Dialog open={open} onOpenChange={onOpenChange}>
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
              className={SELECT_CLASS}
              value={projectId}
              onChange={(e) => {
                onProjectChange(e.target.value);
                set("target_id", "");
              }}
            >
              <option value="">Select…</option>
              {projects.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </select>
          </Field>
          <Field label="Target">
            <select className={SELECT_CLASS} value={form.target_id} onChange={(e) => set("target_id", e.target.value)}>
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
            <Input {...text("name")} />
          </Field>
          <Field label="Profile">
            <select className={SELECT_CLASS} value={form.profile} onChange={(e) => set("profile", e.target.value)}>
              {PROFILES.map((p) => (
                <option key={p}>{p}</option>
              ))}
            </select>
          </Field>
          <div className="sm:col-span-2">
            <Disclosure
              open={showAdvanced}
              onToggle={() => setShowAdvanced((v) => !v)}
              icon={<SlidersHorizontal className="size-3.5 text-muted-foreground" />}
              title="Advanced options"
              note="(optional — defaults are automatic)"
            />
          </div>
          {showAdvanced ? (
            <>
              <Field label="Seeds" hint="One URL per line. Empty uses the target base URL." className="sm:col-span-2">
                <Textarea rows={2} {...text("seeds")} placeholder={"https://app.example.com/"} />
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
                <select className={SELECT_CLASS} value={form.candidateProfile} onChange={(e) => set("candidateProfile", e.target.value)}>
                  {["minimal", "standard", "thorough"].map((p) => (
                    <option key={p}>{p}</option>
                  ))}
                </select>
              </Field>
              <Field label="Raw query injection">
                <select className={SELECT_CLASS} value={form.rawQuery} onChange={(e) => set("rawQuery", e.target.value)}>
                  {["off", "auto", "always"].map((p) => (
                    <option key={p}>{p}</option>
                  ))}
                </select>
              </Field>
              <Field
                label="Recon level"
                hint="standard reads security.txt / OpenID / OpenAPI documents; aggressive also queries the Wayback index (the target host is sent to archive.org)."
              >
                <select className={SELECT_CLASS} value={form.recon} onChange={(e) => set("recon", e.target.value)}>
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
                <Input {...text("openapiSpecURL")} placeholder="https://target.example/openapi.yaml" />
              </Field>
              <Field
                label="Inline OpenAPI / Swagger spec (JSON or YAML)"
                hint="Optional. Paste an OpenAPI 3.x or Swagger 2.0 document in JSON or YAML; its declared endpoints are registered for discovery."
                className="sm:col-span-2"
              >
                <Textarea rows={3} {...text("openapiSpecJSON")} placeholder={"openapi: 3.0.0\npaths:\n  /api/items:\n    get: {}"} />
              </Field>
              <div className="grid grid-cols-3 gap-2 sm:col-span-2">
                <div className="flex flex-col gap-1.5">
                  <div className="flex items-center gap-1">
                    <Label>Max depth</Label>
                    <InfoTip text="How many link hops discovery follows from the seed. 0 = profile default; 1 = seed plus links on it; 3 = up to three hops. Example: /app → /app/admin (depth 1) → /app/admin/users (depth 2)." />
                  </div>
                  <Input {...num("maxDepth")} />
                </div>
                <div className="flex flex-col gap-1.5">
                  <div className="flex items-center gap-1">
                    <Label>Max pages</Label>
                    <InfoTip text="Maximum HTML pages the crawler may fetch. 0 = profile default. Example: 50 stops after 50 pages, which keeps a large site bounded; 200 is a broader crawl." />
                  </div>
                  <Input {...num("maxPages")} />
                </div>
                <div className="flex flex-col gap-1.5">
                  <div className="flex items-center gap-1">
                    <Label>Max endpoints</Label>
                    <InfoTip text="Maximum discovered endpoints kept for testing. 0 = profile default. Example: 100 caps the job list on a huge application; raise it when you need wider coverage." />
                  </div>
                  <Input {...num("maxEndpoints")} />
                </div>
              </div>
              <label className="flex items-center gap-2 text-xs text-foreground">
                <Switch checked={form.quick} onCheckedChange={(v) => set("quick", v)} />
                Quick scan (seeds only)
              </label>
              <label className="flex items-center gap-2 text-xs text-foreground">
                <Switch checked={form.evasion} onCheckedChange={(v) => set("evasion", v)} />
                Eager evasion pack
              </label>
              <div className="rounded-md border border-border bg-muted/30 p-2 sm:col-span-2">
                <div className="mb-1 text-[10px] uppercase tracking-wide text-muted-foreground">Attack capabilities</div>
                <p className="mb-2 text-[10px] text-muted-foreground">
                  Unchecked means the engine is skipped. Discovery still runs; the other selected engines keep working.
                </p>
                <div className="grid gap-2 sm:grid-cols-2">
                  {SKIP_ENGINES.map(([key, label]) => (
                    <label key={key} className="flex items-center gap-2 text-xs text-foreground">
                      <Switch checked={!form[key]} onCheckedChange={(v) => set(key, !v)} />
                      {label}
                    </label>
                  ))}
                </div>
                <OptIn {...bind("enableCommandInjection")} title="OS command injection (opt-in)">
                  Sends harmless arithmetic echo markers; needs state-changing permission for form endpoints.
                </OptIn>
                <OptIn {...bind("enableSSTI")} title="Server-side template injection (opt-in)">
                  Sends harmless arithmetic template expressions; confirms two independent evaluations.
                </OptIn>
                <OptIn {...bind("enableSQLi")} title="SQL injection (opt-in)">
                  Sends quote-breaking probes and boolean true/false pairs; confirmed by the database's own error
                  signature, never a computed marker.
                </OptIn>
                <OptIn {...bind("enableNoSQLi")} title="NoSQL injection (opt-in)">
                  Checks GET query parameters. JSON request bodies on write methods are only tested when the server
                  allows state-changing requests and this scan includes write-like endpoints.
                </OptIn>
                <OptIn {...bind("enableXXE")} title="XML external entity (opt-in)">
                  Only observed XML request bodies; requires an XML endpoint and a callback.
                </OptIn>
                <OptIn {...bind("enableStoredXSS")} title="Stored XSS (opt-in)">
                  Submits benign canary payloads to state-changing forms and checks subsequent pages for stored execution.
                </OptIn>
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
                      No collaborator on this server: start <span className="mono">indago serve -oast-addr …</span> to
                      confirm blind SSRF/XXE/CMDi by callback. Without it those engines only use in-band evidence.
                    </p>
                  )}
                  <OptIn {...bind("allowPrivateOAST")} title="Allow private OAST (RFC 1918 lab)">
                    Lets this scan use a collaborator on a private lab address (e.g. 192.168.103.1). Loopback,
                    link-local/metadata and CGNAT callbacks stay refused.
                  </OptIn>
                </div>
                <OptIn {...bind("skipWriteEndpoints")} title="Skip write-like endpoints (store/update/delete/upload, POST forms)">
                  Keeps XSS probes from creating or changing records. Uncheck only when you intend to test writes.
                </OptIn>
                <OptIn
                  {...bind("skipDownloadEndpoints")}
                  title="Skip export/download endpoints"
                  className="mt-1 flex items-start gap-2 text-xs text-foreground"
                >
                  Avoids large file routes that can stall a worker until timeout.
                </OptIn>
              </div>
              <label className="flex items-center gap-2 text-xs text-foreground">
                <Switch checked={form.library} onCheckedChange={(v) => set("library", v)} />
                XSS payload library (PortSwigger families)
              </label>
              <p className="text-[10px] text-muted-foreground">
                Adds the cheat-sheet families the canonical planner does not carry. Only vectors whose context and
                required characters match the reflection are sent; the profile still caps the total.
              </p>
              <label className="flex items-center gap-2 text-xs text-foreground">
                <Switch checked={form.skipGlobal} onCheckedChange={(v) => set("skipGlobal", v)} />
                Skip header/cookie injection points
              </label>
              <p className="text-[10px] text-muted-foreground">
                Header and cookie probes are useful on small apps but often trigger WAF/CAPTCHA noise on large sites.
                Off by default for the quiet query/form-first plan.
              </p>
              <label className="flex items-center gap-2 text-xs text-foreground">
                <Switch checked={form.skipStatic} onCheckedChange={(v) => set("skipStatic", v)} />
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
                <Input min={0} {...num("maxCandidates")} />
                <p className="text-[11px] text-muted-foreground">0 = profile cap.</p>
              </div>
              <Field label="Max DOM endpoints" hint="Caps pages that receive the per-source DOM probe set. 0 = default 25.">
                <Input min={0} {...num("maxDOMXSSEndpoints")} />
              </Field>
              <Field label="Stop policy">
                <select className={SELECT_CLASS} value={form.stopMode} onChange={(e) => set("stopMode", e.target.value)}>
                  <option value="continue_all">continue after confirmations</option>
                  <option value="first_confirmed">stop at the first confirmed</option>
                  <option value="after_n_confirmed">stop after N confirmed</option>
                  <option value="pause_and_ask">pause and ask</option>
                </select>
              </Field>
              {form.stopMode === "after_n_confirmed" ? (
                <Field label="Confirmed limit (N)">
                  <Input min={1} {...num("stopN")} />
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
                  {...text("proxyPool")}
                />
              </Field>
              <div className="grid grid-cols-4 gap-2 sm:col-span-2">
                <Field label="Discovery conc." hint="0 = profile.">
                  <Input min={0} {...num("cfgDiscovery")} />
                </Field>
                <Field label="HTTP conc.">
                  <Input min={0} {...num("cfgHttp")} />
                </Field>
                <Field label="Browser conc.">
                  <Input min={0} {...num("cfgBrowser")} />
                </Field>
                <Field label="Req/sec">
                  <Input min={0} step="0.5" {...num("cfgRate")} />
                </Field>
              </div>
              <div className="sm:col-span-2">
                <Disclosure
                  open={showExpert}
                  onToggle={() => setShowExpert((v) => !v)}
                  icon={<FlaskConical className="size-3.5 text-muted-foreground" />}
                  title="Expert / Lab options"
                  note="(TLS, IDOR tuning, custom callbacks)"
                  controls="new-scan-expert-options"
                />
              </div>
              {showExpert ? (
                <div id="new-scan-expert-options" className="grid gap-3 sm:col-span-2">
                  <div className="rounded-md border border-border bg-muted/30 p-2">
                    <div className="text-[10px] uppercase tracking-wide text-muted-foreground">TLS / Transport</div>
                    <OptIn {...bind("allowInsecureTLS")} title="Allow insecure TLS (lab/self-signed)">
                      Skips certificate verification for this scan's target traffic (HTTP and browser) so a lab/staging
                      host with a self-signed or mismatched certificate can be tested. Never widens scope; logs a WARN.
                    </OptIn>
                    <OptIn {...bind("randomizeTLS")} title="Randomize TLS fingerprint">
                      Uses a randomized ClientHello (JA3) for raw HTTP requests. Cannot be combined with a proxy pool;
                      browser verification keeps Chromium's own TLS stack.
                    </OptIn>
                  </div>
                  <div className="rounded-md border border-border bg-muted/30 p-2">
                    <div className="mb-2 text-[10px] uppercase tracking-wide text-muted-foreground">IDOR &amp; Access control tuning</div>
                    <Field
                      label="IDOR candidate identifiers"
                      hint="Comma or newline separated foreign object ids (e.g. the victim username a lab brief names). Tried before harvested ids; max 10. Empty uses only harvested ids."
                    >
                      <Textarea rows={2} {...text("idorCandidates")} placeholder={"carlos\n1002"} />
                    </Field>
                    <OptIn {...bind("idorEnumerate")} title="IDOR bounded enumeration">
                      Tries numeric neighbours and a fixed short-slug set. Requires an authenticated session.
                    </OptIn>
                    {form.idorEnumerate ? (
                      <Field label="Enumeration neighbours (N)" hint="0 = engine default 5; ceiling 10." className="mt-2 max-w-[12rem]">
                        <Input min={0} max={10} {...num("idorEnumerateN")} />
                      </Field>
                    ) : null}
                    <OptIn {...bind("enableRoleParam")} title="Client-controlled role flag differential">
                      Compares responses with client-side role/admin flags flipped. GET only, bounded.
                    </OptIn>
                    <OptIn {...bind("enableAccessControlPages")} title="Page-script path disclosure">
                      Follows unpredictable admin paths disclosed in page scripts. GET only, bounded.
                    </OptIn>
                    <OptIn {...bind("enableRoleWrite")} title="Role-field write probe (state-changing)">
                      Tries submitting a role field on profile updates. Rejected for anonymous scans or without the
                      server's -allow-state-changing.
                    </OptIn>
                    <OptIn {...bind("enableAdminStepProbe")} title="Admin multi-step action probe">
                      Replays admin action steps against a non-existent username, so no role can change. Requires a session.
                    </OptIn>
                    <OptIn {...bind("enableObjectFamilyProbe")} title="Object-family probe">
                      Submits the scan's own object, then probes neighbouring ids for cross-user access.
                    </OptIn>
                  </div>
                  <div className="rounded-md border border-border bg-muted/30 p-2">
                    <div className="mb-1 text-[10px] uppercase tracking-wide text-muted-foreground">Per-engine callbacks &amp; XXE body</div>
                    <p className="mb-2 text-[10px] text-muted-foreground">
                      Your own OAST collaborator per engine. Leave empty to use the built-in collaborator (when active)
                      or in-band evidence only. Poll URLs are where Indago reads received interactions.
                    </p>
                    <div className="grid gap-2 sm:grid-cols-2">
                      <Field label="SSRF callback URL">
                        <Input {...text("ssrfCallbackURL")} placeholder="https://oast.example/ssrf" />
                      </Field>
                      <Field label="SSRF poll URL">
                        <Input {...text("ssrfCallbackPollURL")} placeholder="https://oast.example/poll" />
                      </Field>
                      <Field label="XXE callback URL">
                        <Input {...text("xxeCallbackURL")} placeholder="https://oast.example/xxe" />
                      </Field>
                      <Field label="XXE poll URL">
                        <Input {...text("xxeCallbackPollURL")} placeholder="https://oast.example/poll" />
                      </Field>
                      <Field label="Command injection callback URL">
                        <Input {...text("cmdiCallbackURL")} placeholder="https://oast.example/cmdi" />
                      </Field>
                      <Field label="Command injection poll URL">
                        <Input {...text("cmdiCallbackPollURL")} placeholder="https://oast.example/poll" />
                      </Field>
                      <Field
                        label="XXE body URL"
                        hint="In-scope XML endpoint to send the XXE body to, when discovery did not observe one."
                        className="sm:col-span-2"
                      >
                        <Input {...text("xxeBodyURL")} placeholder="https://target.example/api/xml" />
                      </Field>
                      <Field
                        label="XXE body (XML template)"
                        hint="Optional XML request body used as the template for XXE probes; sent verbatim."
                        className="sm:col-span-2"
                      >
                        <Textarea rows={3} {...text("xxeBody")} placeholder={'<?xml version="1.0"?>\n<stockCheck><productId>1</productId></stockCheck>'} />
                      </Field>
                    </div>
                  </div>
                </div>
              ) : null}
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
            <Button variant="ghost" size="sm" onClick={() => onOpenChange(false)}>
              Cancel
            </Button>
            <Button size="sm" variant="outline" disabled={Boolean(busy)} onClick={() => create(false)}>
              {busy === "create" ? "Creating…" : "Create"}
            </Button>
            <Button size="sm" disabled={Boolean(busy)} onClick={() => create(true)}>
              <Play className="size-4" /> {busy === "start" ? "Starting…" : "Create & scan"}
            </Button>
          </div>
        </div>
      </DialogContent>
    </Dialog>
  );
}
