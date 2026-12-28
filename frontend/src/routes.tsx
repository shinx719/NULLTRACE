import type { RouteObject } from "react-router";
import { Layout } from "./components/Layout";
import { AuditDetailPage } from "./pages/AuditDetailPage";
import { AuditsPage } from "./pages/AuditsPage";
import { ComparisonDetailPage } from "./pages/ComparisonDetailPage";
import { ComparisonsPage } from "./pages/ComparisonsPage";
import { NotFoundPage } from "./pages/NotFoundPage";
import { OverviewPage } from "./pages/OverviewPage";
import { ReportsPage } from "./pages/ReportsPage";
import { ScopePage } from "./pages/ScopePage";
import { TargetsPage } from "./pages/TargetsPage";

export const routes: RouteObject[] = [
  {
    path: "/",
    element: <Layout />,
    children: [
      { index: true, element: <OverviewPage /> },
      { path: "targets", element: <TargetsPage /> },
      { path: "targets/:targetId", element: <ScopePage /> },
      { path: "audits", element: <AuditsPage /> },
      { path: "audits/:auditId", element: <AuditDetailPage /> },
      { path: "comparisons", element: <ComparisonsPage /> },
      { path: "comparisons/:comparisonId", element: <ComparisonDetailPage /> },
      { path: "reports", element: <ReportsPage /> },
      { path: "*", element: <NotFoundPage /> },
    ],
  },
];
