import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, buildQuery, parseErrorBody, request } from "./client";

afterEach(() => vi.unstubAllGlobals());

describe("buildQuery", () => {
  it("repeats array params and skips empty values", () => {
    expect(
      buildQuery({ limit: 25, offset: 0, group: ["COMMON", "BASELINE_ONLY"], changed: undefined }),
    ).toBe("?limit=25&offset=0&group=COMMON&group=BASELINE_ONLY");
    expect(buildQuery({ severity: [] })).toBe("");
  });
});

describe("parseErrorBody", () => {
  it("keeps only well-formed codes and reason types", () => {
    const e = parseErrorBody(409, {
      error: {
        code: "AUDITS_INCOMPATIBLE",
        message: "<script>alert(1)</script>",
        details: [{ loc: [], type: "TARGET_MISMATCH" }, { loc: [], type: "<b>x</b>" }, { type: 5 }],
      },
    });
    expect(e.code).toBe("AUDITS_INCOMPATIBLE");
    expect(e.reasons).toEqual(["TARGET_MISMATCH"]);
    expect(e.message).not.toContain("script");
  });

  it("drops malformed codes", () => {
    expect(parseErrorBody(500, { error: { code: "not a code; DROP" } }).code).toBeNull();
    expect(parseErrorBody(502, "<html>").code).toBeNull();
  });
});

describe("request", () => {
  it("maps a hanging request to a timeout error", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(
        (_: unknown, init: RequestInit) =>
          new Promise((_, reject) =>
            init.signal?.addEventListener("abort", () =>
              reject(new DOMException("x", "AbortError")),
            ),
          ),
      ),
    );
    const err = await request("/health", { timeoutMs: 20 }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect((err as ApiError).kind).toBe("timeout");
    expect((err as ApiError).ambiguous).toBe(true);
  });

  it("maps a connection failure to a network error", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(() => Promise.reject(new TypeError("Failed to fetch"))),
    );
    const err = (await request("/health").catch((e: unknown) => e)) as ApiError;
    expect(err.kind).toBe("network");
  });

  it("treats 503 EXECUTOR_UNAVAILABLE as a definite (not ambiguous) refusal", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(
        async () =>
          new Response(JSON.stringify({ error: { code: "EXECUTOR_UNAVAILABLE", message: "x" } }), {
            status: 503,
          }),
      ),
    );
    const err = (await request("/v1/audits/x/start", { method: "POST" }).catch(
      (e: unknown) => e,
    )) as ApiError;
    expect(err.status).toBe(503);
    expect(err.code).toBe("EXECUTOR_UNAVAILABLE");
    expect(err.ambiguous).toBe(false);
  });

  it("treats a proxy 502 without a code as ambiguous", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response("<html>bad gateway</html>", { status: 502 })),
    );
    const err = (await request("/v1/audits", { method: "POST", body: {} }).catch(
      (e: unknown) => e,
    )) as ApiError;
    expect(err.status).toBe(502);
    expect(err.code).toBeNull();
    expect(err.ambiguous).toBe(true);
  });

  it("sends JSON same-origin without automatic retries", async () => {
    const f = vi.fn(async () => new Response(JSON.stringify({ ok: 1 }), { status: 201 }));
    vi.stubGlobal("fetch", f);
    const res = await request<{ ok: number }>("/v1/targets", {
      method: "POST",
      body: { name: "a" },
    });
    expect(res.status).toBe(201);
    expect(f).toHaveBeenCalledTimes(1);
    const [url, init] = f.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("/api/v1/targets");
    expect(init.credentials).toBe("same-origin");
    expect(init.body).toBe('{"name":"a"}');
  });
});
