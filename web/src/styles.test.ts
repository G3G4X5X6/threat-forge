import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";

const css = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "styles.css"), "utf8");

afterEach(() => {
  document.head.replaceChildren();
  document.body.replaceChildren();
});

describe("inspector checkbox layout", () => {
  it("does not stretch checkboxes across the inspector while keeping text fields full width", () => {
    const style = document.createElement("style");
    style.textContent = css;
    document.head.append(style);
    document.body.innerHTML = `
      <aside class="inspector">
        <label class="check">
          <input type="checkbox" />
          Internet exposed
        </label>
        <label class="field">
          <span>Name</span>
          <input class="name" />
        </label>
      </aside>
    `;
    const checkbox = document.querySelector(".inspector .check input");
    const name = document.querySelector(".inspector .field input");
    expect(checkbox).toBeInstanceOf(HTMLInputElement);
    expect(name).toBeInstanceOf(HTMLInputElement);
    expect(getComputedStyle(checkbox as Element).width).not.toBe("100%");
    expect(getComputedStyle(name as Element).width).toBe("100%");
  });
});

describe("canvas element chrome", () => {
  it("keeps threat badges outside clipped node content and hides idle handles", () => {
    const style = document.createElement("style");
    style.textContent = css;
    document.head.append(style);
    document.body.innerHTML = `
      <div class="canvas-desk">
        <div class="canvas-wrap" data-tool="select">
          <div class="react-flow__node react-flow__node-element">
            <div class="node node-dfd node-process">
              <strong>Process</strong>
            </div>
            <span class="node-mark chip">2</span>
            <div class="react-flow__handle"></div>
          </div>
        </div>
      </div>
    `;
    const node = document.querySelector(".canvas-desk .node") as HTMLElement;
    const mark = document.querySelector(".canvas-desk .node-mark") as HTMLElement;
    const handle = document.querySelector(".canvas-desk .react-flow__handle") as HTMLElement;
    expect(getComputedStyle(node).overflow).not.toBe("hidden");
    expect(mark.parentElement?.classList.contains("node")).toBe(false);
    expect(Number.parseFloat(getComputedStyle(handle).opacity)).toBe(0);
  });

  it("shows handles while connecting or when a node is selected or hovered", () => {
    expect(css).toMatch(
      /\.canvas-desk \.canvas-wrap\[data-tool="connect"\][\s\S]*?\.react-flow__handle[\s\S]*?opacity:\s*1/,
    );
    expect(css).toMatch(/\.canvas-desk \.react-flow__node\.selected[\s\S]*?\.react-flow__handle[\s\S]*?opacity:\s*1/);
    expect(css).toMatch(/\.canvas-desk \.react-flow__node:hover[\s\S]*?\.react-flow__handle[\s\S]*?opacity:\s*1/);
    expect(css).toMatch(/\.canvas-desk \.node-selected/);
  });

  it("stretches stamp connection rails along each edge and styles flow endpoints", () => {
    expect(css).toMatch(/\.canvas-desk[\s\S]*?\.node-handle-magnet/);
    expect(css).toMatch(/\.canvas-desk[\s\S]*?\.node-handle-pin/);
    expect(css).toMatch(/\.canvas-desk[\s\S]*?\.flow-endpoint/);
    expect(css).toMatch(/\.canvas-desk[\s\S]*?\.flow-connection-line/);
    expect(css).toMatch(
      /data-tool="connect"[\s\S]*?\.react-flow__handle\.node-handle-pin[\s\S]*?pointer-events:\s*none/,
    );
    expect(css).toMatch(/\.react-flow__edgelabel-renderer[\s\S]*?z-index:\s*12/);
  });

  it("forces trust-boundary shells to ignore pointer events so flows underneath stay selectable", () => {
    expect(css).toMatch(
      /\.canvas-desk \.react-flow__node-boundary\s*\{[^}]*pointer-events:\s*none\s*!important/,
    );
  });

  it("styles a line trust-boundary stroke and vertex handles under the canvas desk", () => {
    expect(css).toMatch(/\.canvas-desk \.boundary-line-hit[\s\S]*?pointer-events:\s*stroke/);
    expect(css).toMatch(/\.canvas-desk \.boundary-vertex/);
    expect(css).not.toMatch(/\.boundary-line-label/);
    expect(css).toMatch(/\.canvas-desk \.boundary-line-name/);
  });

  it("styles selected flow waypoint handles under the canvas desk", () => {
    expect(css).toMatch(/\.canvas-desk[\s\S]*?\.flow-waypoint/);
    expect(css).toMatch(/\.canvas-desk[\s\S]*?\.flow-waypoint-ghost/);
  });

  it("styles the pane context menu separator under the canvas desk", () => {
    expect(css).toMatch(/\.canvas-desk[\s\S]*?\.menu-sep/);
    expect(css).toMatch(/\.canvas-context-menu[\s\S]*?\.menu-sep/);
  });

  it("pins the context-menu anchor at fixed screen coordinates", () => {
    expect(css).toMatch(/\.canvas-context-menu-anchor\s*\{[^}]*position:\s*fixed/);
  });

  it("does not style kit method copy or shortcut hints in the left palette", () => {
    expect(css).not.toMatch(/\.palette-method/);
    expect(css).not.toMatch(/\.palette-hint/);
  });

  it("styles a sheet text stamp as wrapping annotation, not a DFD process", () => {
    expect(css).toMatch(/\.canvas-desk \.node-text[\s\S]*?white-space:\s*pre-wrap/);
    expect(css).toMatch(/\.canvas-desk \.node-text\.node-selected[\s\S]*?box-shadow:\s*none/);
    expect(css).toMatch(/\.canvas-desk \.stamp-text/);
  });

  it("marks unlocked stamp buttons as grab-draggable", () => {
    expect(css).toMatch(/\.canvas-desk \.stamp-btn:not\(:disabled\)[\s\S]*?cursor:\s*grab/);
    expect(css).toMatch(/\.canvas-desk \.stamp-btn[\s\S]*?-webkit-user-drag:\s*none/);
  });
});

describe("workspace overflow tabs", () => {
  it("scopes the more trigger caret and current overflow item to the workspace chrome", () => {
    expect(css).toMatch(/\.workspace-tabs \.workspace-more::after/);
    expect(css).toMatch(/\.workspace-more-menu \.menu-item\[aria-current="page"\]/);
  });
});

describe("import draft review strip", () => {
  it("marks the pending import with an oxide inset so it is distinct from validation", () => {
    expect(css).toMatch(/\.import-draft\s*\{[^}]*box-shadow:\s*inset 4px 0 0 var\(--oxide\)/);
    expect(css).toMatch(/\.import-draft-block/);
  });
});

describe("ATT&CK coverage cells", () => {
  it("uses oxide, patina, and mute for coverage states", () => {
    expect(css).toMatch(/\.attack-matrix/);
    expect(css).toMatch(/\.attack-cell-candidate\s*\{[^}]*border-color:\s*var\(--oxide\)/);
    expect(css).toMatch(/\.attack-cell-threat\s*\{[^}]*background:\s*var\(--patina\)/);
    expect(css).toMatch(/\.attack-cell-none/);
  });
});
