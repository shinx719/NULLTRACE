import { act, renderHook } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { useMutation } from "./useMutation";

describe("useMutation", () => {
  it("ignores a second call while the first is pending (no double POST)", async () => {
    let release!: () => void;
    const fn = vi.fn(() => new Promise<string>((r) => (release = () => r("ok"))));
    const { result } = renderHook(() => useMutation(fn));
    let first!: Promise<unknown>;
    let second!: Promise<unknown>;
    act(() => {
      first = result.current.run(undefined);
      second = result.current.run(undefined);
    });
    expect(await second).toBeNull();
    release();
    await act(async () => {
      expect(await first).toEqual({ ok: true, value: "ok" });
    });
    expect(fn).toHaveBeenCalledTimes(1);
  });

  it("does not retry on failure", async () => {
    const fn = vi.fn(() => Promise.reject(new TypeError("network")));
    const { result } = renderHook(() => useMutation(fn));
    await act(async () => {
      const r = await result.current.run(undefined);
      expect(r?.ok).toBe(false);
    });
    expect(fn).toHaveBeenCalledTimes(1);
    expect(result.current.error?.kind).toBe("network");
  });
});
