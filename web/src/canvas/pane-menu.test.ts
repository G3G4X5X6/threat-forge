import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const src = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "ArchitectureCanvas.tsx"), "utf8");
const actions = src.slice(src.indexOf('menu-meta">Actions'), src.indexOf("</DropdownMenu.Content>"));

describe("pane context menu", () => {
  it("offers Export SVG among sheet actions and keeps it available while locked", () => {
    expect(actions).toContain("Export SVG");
    expect(actions).toMatch(/Next STRIDE[\s\S]*Export SVG/);
    expect(actions).not.toMatch(/Export SVG[\s\S]{0,120}disabled=\{locked\}/);
  });
});
