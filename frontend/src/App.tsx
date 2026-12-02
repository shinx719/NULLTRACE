import { useEffect, useState } from "react";

type BackendState =
  { kind: "loading" } | { kind: "ok"; version: string } | { kind: "error"; message: string };

interface HealthResponse {
  status: string;
  service: string;
  version: string;
}

function isHealthResponse(value: unknown): value is HealthResponse {
  if (typeof value !== "object" || value === null) return false;
  const v = value as Record<string, unknown>;
  return typeof v.status === "string" && typeof v.version === "string";
}

export default function App() {
  const [backend, setBackend] = useState<BackendState>({ kind: "loading" });

  useEffect(() => {
    const controller = new AbortController();
    fetch("/api/health", { signal: controller.signal })
      .then(async (response) => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        const body: unknown = await response.json();
        if (!isHealthResponse(body) || body.status !== "ok") {
          throw new Error("неожиданный ответ");
        }
        setBackend({ kind: "ok", version: body.version });
      })
      .catch((error: unknown) => {
        if (controller.signal.aborted) return;
        setBackend({ kind: "error", message: error instanceof Error ? error.message : "ошибка" });
      });
    return () => controller.abort();
  }, []);

  return (
    <main className="min-h-screen bg-slate-950 text-slate-100 flex items-center justify-center p-8">
      <div className="max-w-md w-full space-y-4">
        <h1 className="text-3xl font-semibold tracking-tight">NULLTRACE</h1>
        <p className="text-slate-400">Каркас приложения. Функционал аудита ещё не реализован.</p>
        <p className="text-sm" data-testid="backend-status">
          Backend: {backend.kind === "loading" && <span className="text-slate-400">проверка…</span>}
          {backend.kind === "ok" && (
            <span className="text-emerald-400">доступен (v{backend.version})</span>
          )}
          {backend.kind === "error" && (
            <span className="text-rose-400">недоступен ({backend.message})</span>
          )}
        </p>
      </div>
    </main>
  );
}
