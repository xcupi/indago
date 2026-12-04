import { lazy, Suspense, type ReactNode } from "react";
import { TooltipProvider } from "@/components/ui/controls";
import Layout from "@/components/Layout";
import { ErrorBoundary } from "@/components/ErrorBoundary";
import { useRoute } from "@/lib/router";

// Each route loads in its own chunk so the initial bundle only carries the
// shell (layout, router, shared UI) plus whichever page the operator lands on.
const Dashboard = lazy(() => import("@/pages/Dashboard"));
const Projects = lazy(() => import("@/pages/Projects"));
const ProjectDetail = lazy(() => import("@/pages/ProjectDetail"));
const Scans = lazy(() => import("@/pages/Scans"));
const ScanDetail = lazy(() => import("@/pages/ScanDetail"));
const Settings = lazy(() => import("@/pages/Settings"));
const Bounty = lazy(() => import("@/pages/Bounty"));
const FindingsPage = lazy(() =>
  import("@/pages/Collections").then((m) => ({ default: m.FindingsPage })),
);
const ReportsPage = lazy(() =>
  import("@/pages/Collections").then((m) => ({ default: m.ReportsPage })),
);

function PageFallback() {
  return (
    <div role="status" aria-live="polite" className="space-y-4">
      <span className="sr-only">Loading view…</span>
      <div className="h-6 w-48 animate-pulse rounded-md bg-muted" aria-hidden="true" />
      <div className="h-4 w-72 animate-pulse rounded-md bg-muted/70" aria-hidden="true" />
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3" aria-hidden="true">
        {[0, 1, 2].map((i) => (
          <div key={i} className="h-24 animate-pulse rounded-lg bg-muted/50" />
        ))}
      </div>
      <p className="text-xs text-muted-foreground" aria-hidden="true">
        Loading view…
      </p>
    </div>
  );
}

export default function App() {
  const route = useRoute();
  const [first, second] = route;

  let page: ReactNode;
  switch (first) {
    case "projects":
      page = second ? <ProjectDetail id={second} /> : <Projects />;
      break;
    case "scans":
      page = second ? <ScanDetail id={second} /> : <Scans />;
      break;
    case "bounty":
      page = <Bounty />;
      break;
    case "findings":
      page = <FindingsPage />;
      break;
    case "reports":
      page = <ReportsPage />;
      break;
    case "settings":
      page = <Settings />;
      break;
    case "dashboard":
    case undefined:
      page = <Dashboard />;
      break;
    default:
      page = <Dashboard />;
  }

  return (
    <TooltipProvider>
      <Layout route={route}>
        <ErrorBoundary key={route.join("/")}>
          <Suspense fallback={<PageFallback />}>{page}</Suspense>
        </ErrorBoundary>
      </Layout>
    </TooltipProvider>
  );
}
