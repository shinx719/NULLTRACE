import { describe, expect, it } from "vitest";
import { ru } from "./ru";

function strings(value: unknown): string[] {
  if (typeof value === "string") return [value];
  if (typeof value === "function")
    return [String((value as (...a: unknown[]) => unknown)(1, 2, 3))];
  if (Array.isArray(value)) return value.flatMap(strings);
  if (typeof value === "object" && value !== null) return Object.values(value).flatMap(strings);
  return [];
}

describe("REQ-027 wording", () => {
  it("UI texts contain no remediation statuses", () => {
    const all = strings(ru).join("\n");
    for (const banned of [
      /устранен[оа]?\b/i,
      /исправлен[оа]?\b/i,
      /\bFIXED\b/,
      /\bRESOLVED\b/,
      /\bREMEDIATED\b/,
    ]) {
      expect(all).not.toMatch(banned);
    }
  });

  it("states the mandatory interpretation limits", () => {
    const points = ru.req027.points.join(" ");
    expect(points).toContain("2xx не является доказательством нарушения авторизации");
    expect(points).toContain("3xx не является доказательством доступа к содержимому");
    expect(points).toContain("не является процентом ухудшения");
    expect(ru.comparisons.jaccardHelp).toContain("не оценка защищённости");
  });
});
