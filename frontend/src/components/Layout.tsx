import type { ReactNode } from "react";
import {
  Activity,
  FileText,
  GitCompareArrows,
  LayoutDashboard,
  RotateCw,
  ShieldHalf,
  Target as TargetIcon,
} from "lucide-react";
import { NavLink, Outlet } from "react-router";
import { api } from "../api/endpoints";
import { useApiQuery } from "../hooks/useApiQuery";
import { t } from "../i18n";

const NAV = [
  { to: "/", label: t.nav.overview, icon: LayoutDashboard, end: true },
  { to: "/targets", label: t.nav.targets, icon: TargetIcon, end: false },
  { to: "/audits", label: t.nav.audits, icon: Activity, end: false },
  { to: "/comparisons", label: t.nav.comparisons, icon: GitCompareArrows, end: false },
];

export function BackendStatus() {
  const health = useApiQuery("health", (signal) => api.health(signal));
  const state = health.data ? "ok" : health.error ? "error" : "loading";
  return (
    <div
      className="flex items-center gap-2 text-sm"
      data-testid="backend-status"
      data-state={state}
    >
      <span
        className={`size-2.5 rounded-full ${
          state === "ok" ? "bg-emerald-400" : state === "error" ? "bg-rose-500" : "bg-slate-500"
        }`}
        aria-hidden
      />
      <span className="text-slate-400">{t.backend.label}:</span>
      {state === "loading" && <span className="text-slate-400">{t.backend.checking}</span>}
      {state === "ok" && health.data && (
        <span className="text-emerald-300">{t.backend.available(health.data.version)}</span>
      )}
      {state === "error" && <span className="text-rose-300">{t.backend.unavailable}</span>}
      <button
        type="button"
        className="btn-ghost btn px-2 py-1"
        onClick={health.reload}
        aria-label={t.backend.recheck}
        title={t.backend.recheck}
      >
        <RotateCw className="size-3.5" aria-hidden />
      </button>
    </div>
  );
}

export function Layout() {
  return (
    <div className="min-h-screen lg:grid lg:grid-cols-[15rem_1fr]">
      <a href="#main" className="sr-only focus:not-sr-only focus:absolute focus:p-2">
        {t.app.skipToContent}
      </a>
      <aside className="border-b border-ink-700 bg-ink-900 lg:sticky lg:top-0 lg:h-screen lg:border-r lg:border-b-0">
        <div className="flex items-center gap-3 px-5 py-5">
          <ShieldHalf className="size-8 text-cyan-400" aria-hidden />
          <div>
            <p className="text-lg font-bold tracking-[0.18em] text-white">{t.app.name}</p>
            <p className="text-xs text-cyan-300/80">{t.app.slogan}</p>
          </div>
        </div>
        <nav
          className="flex gap-1 overflow-x-auto px-3 pb-3 lg:flex-col lg:pb-0"
          aria-label="Основная навигация"
        >
          {NAV.map(({ to, label, icon: Icon, end }) => (
            <NavLink
              key={to}
              to={to}
              end={end}
              className={({ isActive }) =>
                `flex items-center gap-3 rounded-md px-3 py-2.5 text-sm font-medium whitespace-nowrap ${
                  isActive
                    ? "bg-cyan-500/15 text-cyan-200 ring-1 ring-cyan-500/40"
                    : "text-slate-300 hover:bg-ink-800 hover:text-white"
                }`
              }
            >
              <Icon className="size-4.5" aria-hidden />
              {label}
            </NavLink>
          ))}
          <span
            className="flex cursor-not-allowed items-center gap-3 rounded-md px-3 py-2.5 text-sm whitespace-nowrap text-slate-500"
            aria-disabled="true"
            title={t.nav.reportsUnavailable}
          >
            <FileText className="size-4.5" aria-hidden />
            {t.nav.reports}
            <span className="chip border-ink-600 text-[0.65rem] text-slate-500">T-019</span>
          </span>
        </nav>
      </aside>
      <div className="min-w-0">
        <header className="flex items-center justify-end border-b border-ink-700 px-6 py-3">
          <BackendStatus />
        </header>
        <main id="main" className="mx-auto max-w-[1600px] space-y-6 px-4 py-6 sm:px-6 lg:px-8">
          <Outlet />
        </main>
      </div>
    </div>
  );
}

export function PageHeader({
  title,
  subtitle,
  actions,
}: {
  title: string;
  subtitle?: string;
  actions?: ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-end justify-between gap-4">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-white">{title}</h1>
        {subtitle && <p className="mt-1 text-slate-400">{subtitle}</p>}
      </div>
      {actions && <div className="flex flex-wrap gap-2">{actions}</div>}
    </div>
  );
}

export function Panel({
  title,
  actions,
  children,
  testId,
}: {
  title?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  testId?: string;
}) {
  return (
    <section className="panel" data-testid={testId}>
      {(title || actions) && (
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-ink-700 px-5 py-3">
          {title && <h2 className="panel-title">{title}</h2>}
          {actions}
        </div>
      )}
      <div className="space-y-4 p-5">{children}</div>
    </section>
  );
}

export function StatTile({
  label,
  value,
  hint,
  testId,
}: {
  label: string;
  value: ReactNode;
  hint?: ReactNode;
  testId?: string;
}) {
  return (
    <div className="rounded-lg border border-ink-700 bg-ink-850 px-4 py-3" data-testid={testId}>
      <p className="text-sm text-slate-400">{label}</p>
      <p
        className="mt-1 text-2xl font-semibold text-white tabular-nums"
        data-testid={testId ? `${testId}-value` : undefined}
      >
        {value}
      </p>
      {hint && <p className="mt-1 text-xs text-slate-400">{hint}</p>}
    </div>
  );
}
