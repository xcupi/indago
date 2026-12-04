// Minimal typed surface of the control API. The server's JSON is authoritative;
// these are the fields the UI reads, grouped by area.

export type ID = string;

export interface Project {
  id: ID;
  name: string;
  notes?: string;
  auth_state_path?: string;
  hunting_user_agent?: string;
  hunting_user_agent_replace?: boolean;
  created_at: string;
  updated_at?: string;
}

export interface AuthProfile {
  id: ID;
  project_id: ID;
  name: string;
  login_url?: string;
  success_url?: string;
  state_path?: string;
  created_at: string;
  updated_at?: string;
}

export interface Target {
  id: ID;
  project_id: ID;
  name: string;
  base_url: string;
  auth_profile_id?: ID;
  created_at: string;
}

export interface Scope {
  project_id: ID;
  include_hosts: string[];
  /**
   * Wildcard half of the scope: these hosts' SUBDOMAINS are in scope and the
   * hosts themselves are not (a bug-bounty `*.example.com` asset imports here).
   * Kept separate from include_hosts because the two authorize different
   * things; the API preserves an absent field, so a save must send it.
   */
  subdomain_only_hosts?: string[];
  exclude_hosts: string[];
  include_path_prefixes: string[];
  exclude_path_prefixes: string[];
  /**
   * Explicit scheme/port allowlist ("https://app.example.com",
   * "http://app.example.com:8080", "https://*.example.com"). When non-empty it
   * is enforced on top of the host/path rules, so it can only narrow a scope.
   * Empty with allow_any_scheme_ports=false is the legacy any-scheme/any-port
   * behaviour (a scope saved before origins existed).
   */
  allowed_origins?: string[];
  /** Explicit opt-out to the legacy any-scheme/any-port behaviour. */
  allow_any_scheme_ports?: boolean;
  allow_subdomains: boolean;
}

export interface ScanStats {
  endpoints_discovered: number;
  parameters_discovered: number;
  jobs_queued: number;
  jobs_completed: number;
  jobs_failed?: number;
  jobs_canceled?: number;
  jobs_total?: number;
  findings_confirmed: number;
  findings_rejected: number;
  findings_inconclusive: number;
}

export interface ScanConfig {
  discovery_concurrency?: number;
  http_concurrency?: number;
  browser_concurrency?: number;
  requests_per_second?: number;
  max_depth?: number;
  max_pages?: number;
  max_endpoints?: number;
  skip_reflected_xss?: boolean;
  skip_dom_xss?: boolean;
  skip_access_control?: boolean;
  skip_idor?: boolean;
  skip_info_disclosure?: boolean;
  skip_ssrf?: boolean;
  skip_cors?: boolean;
  skip_open_redirect?: boolean;
  skip_graphql?: boolean;
  skip_csrf?: boolean;
  skip_prototype_pollution?: boolean;
  skip_cache_poisoning?: boolean;
  skip_file_upload?: boolean;
  skip_path_traversal?: boolean;
  skip_security_headers?: boolean;
  skip_method_tls?: boolean;
  skip_websocket?: boolean;
  skip_host_header?: boolean;
  skip_jwt?: boolean;
  openapi_spec_json?: string;
  openapi_spec_url?: string;
  enable_command_injection?: boolean;
  enable_ssti?: boolean;
  enable_sqli?: boolean;
  enable_nosqli?: boolean;
  enable_xxe?: boolean;
  enable_stored_xss?: boolean;
  allow_private_oast?: boolean;
  skip_write_endpoints?: boolean;
  skip_download_endpoints?: boolean;
  max_dom_xss_endpoints?: number;
  skip_global_injection?: boolean;
  skip_static_assets?: boolean;
  // Expert / lab options (internal/web/scans.go createScanRequest).
  allow_insecure_tls?: boolean;
  randomize_tls_fingerprint?: boolean;
  idor_candidates?: string[];
  idor_enumerate?: boolean;
  idor_enumerate_n?: number;
  enable_role_param?: boolean;
  enable_access_control_pages?: boolean;
  enable_role_write?: boolean;
  enable_admin_step_probe?: boolean;
  enable_object_family_probe?: boolean;
  ssrf_callback_url?: string;
  ssrf_callback_poll_url?: string;
  xxe_callback_url?: string;
  xxe_callback_poll_url?: string;
  xxe_body_url?: string;
  xxe_body?: string;
  command_injection_callback_url?: string;
  command_injection_callback_poll_url?: string;
}

export interface Scan {
  id: ID;
  project_id: ID;
  target_id: ID;
  name?: string;
  state: string;
  profile: string;
  config: ScanConfig;
  stop?: { mode?: string; confirmed_limit?: number };
  session_id?: string;
  seed_urls?: string[];
  discovery?: string;
  stats: ScanStats;
  error?: string;
  created_at: string;
  started_at?: string;
  updated_at: string;
  ended_at?: string;
}

export interface Finding {
  id: ID;
  scan_id: ID;
  project_id?: ID;
  vuln_class: string;
  verdict: string;
  severity: string;
  confidence: string;
  title: string;
  summary?: string;
  endpoint_id?: ID;
  location?: string;
  evidence_ids?: ID[];
  provenance?: { engine?: string; discovery_source?: string; detected_at?: string; assessment?: string };
  review_reason?: string;
  review_reason_label?: string;
  detail?: string;
  created_at: string;
  updated_at?: string;
}

export interface Evidence {
  id: ID;
  scan_id: ID;
  finding_id?: ID;
  kind: string;
  media_type?: string;
  size: number;
  sha256?: string;
  note?: string;
  created_at: string;
}

/** Evidence metadata as returned by GET /api/scans/{id}/evidence. */
export interface EvidenceView {
  id: ID;
  kind: string;
  role: "baseline" | "candidate" | "browser" | string;
  media_type?: string;
  size: number;
  sha256?: string;
  created_at: string;
}

/** The scan evidence endpoint groups evidence under the finding it backs. */
export interface ScanEvidenceGroup {
  finding_id: ID;
  finding_title: string;
  verdict: string;
  section: string;
  verified_candidate?: string;
  evidence: EvidenceView[];
}

export interface Report {
  id: ID;
  scan_id: ID;
  project_id?: ID;
  format: string;
  template?: string;
  path?: string;
  summary?: Record<string, unknown>;
  created_at: string;
}

export interface EndpointRow {
  id: ID;
  scan_id?: ID;
  method: string;
  url: string;
  content_type?: string;
  status?: string;
  dom?: { sinks?: string[] } | string;
  parameters?: Array<{ name: string; location: string; example?: string }>;
  [key: string]: unknown;
}

export interface TestRow {
  id: ID;
  scan_id?: ID;
  job_id?: string;
  vuln_class: string;
  status: string;
  outcome?: string;
  method?: string;
  url?: string;
  note?: string;
  error?: string;
  started_at?: string;
  finished_at?: string;
}

export interface CoverageCapability {
  key: string;
  label: string;
  enabled: boolean;
  tests: number;
  completed: number;
  skipped: number;
  failed: number;
  incomplete: number;
  note?: string;
}

export interface Coverage {
  scan_id?: ID;
  coverage_gaps?: boolean;
  tests?: { total?: number; completed?: number; skipped?: number; failed?: number; incomplete?: number };
  parameters?: { total?: number; tested?: number; skipped?: number; errored?: number; not_run?: number; partial?: number; pending?: number };
  capabilities?: CoverageCapability[];
  reasons?: Array<{ code?: string; severity?: string; title?: string; advice?: string; count?: number; examples?: string[] }>;
  warnings?: Array<{ code?: string; severity?: string; message?: string }>;
  [key: string]: unknown;
}

export interface Capabilities {
  version?: string;
  browser_enabled?: boolean;
  browser_sandbox?: boolean;
  state_changing_allowed?: boolean;
  interactive_login?: boolean;
  /** A built-in OAST collaborator is listening; SSRF/XXE/CMDi share it. */
  oast_enabled?: boolean;
  /** Base URL the target can reach for callbacks (absent when OAST is off). */
  oast_callback_url?: string;
  /** Server default: private (RFC 1918/ULA) OAST collaborators are allowed. */
  allow_private_oast?: boolean;
  [key: string]: unknown;
}

export interface LLMConfigView {
  provider?: string;
  model?: string;
  base_url?: string;
  has_key?: boolean;
  api_key_env?: string;
  enabled?: boolean;
  [key: string]: unknown;
}

export interface TechItem {
  name: string;
  category: string;
  confidence?: string;
  count: number;
  sources?: string[];
  examples?: string[];
}

export interface ScanTechInventory {
  scan_id: ID;
  endpoints_analyzed: number;
  technologies: TechItem[];
  languages: string[];
  frameworks: string[];
  templates: string[];
  servers: string[];
  powered_by?: string[];
  waf_vendors?: string[];
  content_kinds?: Record<string, number>;
}

