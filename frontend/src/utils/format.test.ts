import { describe, expect, it } from "vitest";
import { formatCwe, formatInt, formatRatio, formatRelativeChange } from "./format";

describe("formatRelativeChange", () => {
  it("multiplies the API fraction by 100", () => {
    expect(formatRelativeChange(0.375)).toBe("+37,5 %");
    expect(formatRelativeChange(0.647059)).toBe("+64,71 %");
    expect(formatRelativeChange(-0.75)).toBe("-75 %");
    expect(formatRelativeChange(-1)).toBe("-100 %");
    expect(formatRelativeChange(0)).toBe("0 %");
  });

  it("renders null as undefined change, never NaN or Infinity", () => {
    expect(formatRelativeChange(null)).toBe("Не определено (baseline = 0)");
    for (const bad of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, undefined]) {
      const text = formatRelativeChange(bad);
      expect(text).toBe("—");
      expect(text).not.toMatch(/NaN|Infinity|∞/);
    }
  });
});

describe("formatRatio", () => {
  it("keeps the 6-digit API value (Jaccard is not a percentage)", () => {
    expect(formatRatio(0.727273)).toBe("0,727273");
    expect(formatRatio(1)).toBe("1");
    expect(formatRatio(Number.NaN)).toBe("—");
  });
});

describe("formatCwe / formatInt", () => {
  it("renders numeric and NULL CWE distinctly", () => {
    expect(formatCwe(693)).toBe("CWE-693");
    expect(formatCwe(null)).toBe("не указан");
  });
  it("formats integers and rejects non-finite", () => {
    expect(formatInt(17)).toBe("17");
    expect(formatInt(Number.POSITIVE_INFINITY)).toBe("—");
  });
});
