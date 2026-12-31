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
    expect(css).toMatch(/\.react-flow__edgelabel-renderer[\s\S]*?z-index:\s*var\(--z-canvas-overlay\)/);
  });

  it("keeps the React Flow layering ladder below the page overlays", () => {
    const z = (name: string) => {
      const match = css.match(new RegExp(`--${name}:\\s*(\\d+)`));
      expect(match, `${name} should be defined`).not.toBeNull();
      return Number(match![1]);
    };
    // Canvas interior must never escape above the page chrome.
    for (const name of [
      "z-canvas-label",
      "z-canvas-pin",
      "z-canvas-badge",
      "z-canvas-resize",
      "z-canvas-handle",
      "z-canvas-grab",
      "z-canvas-overlay",
      "z-canvas-panel",
    ]) {
      expect(z(name), `${name} must sit under the modal scrim`).toBeLessThan(z("z-overlay"));
    }
    // A menu opened from inside a modal has to paint above that modal.
    expect(z("z-menu")).toBeGreaterThan(z("z-panel"));
    expect(z("z-tip")).toBeGreaterThan(z("z-menu"));
    expect(z("z-toast")).toBeGreaterThan(z("z-panel"));
    // Nothing may outrank the escape hatches.
    expect(z("z-top")).toBeGreaterThan(z("z-tip"));
  });

  it("styles React Flow's own chrome instead of letting the vendor defaults through", () => {
    expect(css).toMatch(/\.canvas-desk \.react-flow__controls\b/);
    expect(css).toMatch(/\.canvas-desk \.react-flow__controls-button\b/);
    expect(css).toMatch(/\.canvas-desk \.react-flow__selection[\s\S]*?var\(--wash\)/);
    expect(css).toMatch(/\.canvas-desk \.flow-edge-hit\s*\{[^}]*pointer-events:\s*stroke/);
    expect(css).toMatch(/\.canvas-desk \.flow-edge-mark-medium/);
    expect(css).toMatch(/\.canvas-desk \.react-flow__node-element \.react-flow__handle\s*\{[^}]*border-radius:\s*0/);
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

  it("keeps a data flow's protocol out of the name box and lets the box be dragged along the line", () => {
    expect(css).toMatch(/\.canvas-desk \.flow-edge-label\s*\{[^}]*cursor:\s*grab/);
    expect(css).toMatch(/\.canvas-desk \.flow-edge-label\s*\{[^}]*touch-action:\s*none/);
    expect(css).toMatch(/\.canvas-desk \.flow-edge-label-name\s*\{/);
    expect(css).toMatch(/\.canvas-desk \.flow-edge-label-protocol\s*\{[^}]*color:\s*var\(--oxide\)/);
    expect(css).toMatch(/\.canvas-desk \.flow-edge-label-protocol\s*\{[^}]*border-top:/);
    // The name is pinned onto the line itself, so there is no leader line to draw.
    expect(css).not.toMatch(/flow-edge-leader/);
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

describe("section nav", () => {
  it("marks the open section with the same active underline the workspace tabs use", () => {
    expect(css).toMatch(/\.section-nav\s*\{[^}]*border-bottom:\s*1px solid var\(--rule\)/);
    expect(css).toMatch(/\.section-nav a\[aria-current="page"\]\s*\{[^}]*border-bottom-color:\s*var\(--patina\)/);
    // Links wrap instead of scrolling away, so every section stays reachable on narrow screens.
    expect(css).toMatch(/\.section-nav\s*\{[^}]*flex-wrap:\s*wrap/);
  });
});

describe("import draft review strip", () => {
  it("marks the pending import with an oxide inset so it is distinct from validation", () => {
    expect(css).toMatch(/\.import-draft\s*\{[^}]*box-shadow:\s*inset 4px 0 0 var\(--oxide\)/);
    expect(css).toMatch(/\.import-draft-block/);
  });
});

describe("validation summary strip", () => {
  it("lays the dismissal inside the strip's own row so the strip keeps one line", () => {
    // The strip is the row: no second line for the close to sit on.
    expect(css).toMatch(/\.issue-strip\s*\{[^}]*display:\s*flex[^}]*align-items:\s*center/);
    expect(css).toMatch(/\.issue-strip\s*\{[^}]*flex-wrap:\s*wrap/);
    // A kicker is capped at 62ch; the strip has to span the pane so the close can reach its end.
    expect(css).toMatch(/\.issue-strip\s*\{[^}]*max-width:\s*none/);
    // A compact glyph, not a control-height button that would grow the strip.
    expect(css).toMatch(/\.issue-strip-close\s*\{[^}]*height:\s*auto/);
    expect(css).toMatch(/\.issue-strip-row \.issue-strip-close\s*\{[^}]*margin-left:\s*auto/);
    expect(css).not.toMatch(/issue-strip-head|issue-strip-count/);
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

/** Everything outside the :root token block, so literal values are easy to audit. */
function bodyOutsideTokenBlock(source: string) {
  return source.replace(/:root\s*\{[\s\S]*?\n\}/, "");
}

describe("design tokens", () => {
  it("defines every custom property it consumes", () => {
    const defined = new Set(
      [...css.matchAll(/(--[a-z0-9-]+)\s*:/g)].map((match) => match[1]),
    );
    const used = new Set([...css.matchAll(/var\((--[a-z0-9-]+)/g)].map((match) => match[1]));
    const missing = [...used].filter((name) => !defined.has(name));
    expect(missing, `undefined custom properties: ${missing.join(", ")}`).toEqual([]);
  });

  it("never makes a custom property reference itself, which the spec voids", () => {
    const declaration = /^\s*(--[a-z0-9-]+):\s*([^;]+);/;
    const cyclic: string[] = [];
    for (const line of css.split("\n")) {
      const match = declaration.exec(line);
      if (!match) continue;
      if (new RegExp(`var\\(\\s*${match[1]}\\s*[,)]`).test(match[2])) cyclic.push(match[1]);
    }
    expect(cyclic, `cyclic custom properties: ${cyclic.join(", ")}`).toEqual([]);
  });

  it("keeps literal colours inside the token block so a palette change stays in one place", () => {
    const body = bodyOutsideTokenBlock(css);
    const literals = [
      ...body.matchAll(/#[0-9a-fA-F]{3,8}\b/g),
      ...body.matchAll(/rgba?\([^)]*\)/g),
    ].map((match) => match[0]);
    expect(literals, `raw colours outside :root: ${literals.join(", ")}`).toEqual([]);
  });
});

describe("shared control primitives", () => {
  it("gives every button the control height without needing a wrapping row", () => {
    expect(css).toMatch(/\.btn\s*\{[^}]*height:\s*var\(--control-height\)/);
    expect(css).not.toMatch(/\.row:has\(/);
  });

  it("styles the native controls that previously fell through to the browser default", () => {
    for (const selector of [
      "input::placeholder",
      "input:disabled",
      "textarea:disabled",
      "input[readonly]",
      'input[type="checkbox"]',
      'input[type="file"]',
      "input[type=\"file\"]::file-selector-button",
      "input:-webkit-autofill",
      'input[aria-invalid="true"]',
    ]) {
      const escaped = selector.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      expect(css, `${selector} has no rule`).toMatch(new RegExp(escaped));
    }
  });

  it("keeps a visible keyboard ring on menu items instead of only a hover wash", () => {
    expect(css).toMatch(/\.menu-item:focus-visible\s*\{[^}]*outline:/);
    expect(css).not.toMatch(/\.menu-item:focus\s*\{[^}]*outline:\s*none/);
  });

  it("gives loading, empty and toast states a real treatment", () => {
    expect(css).toMatch(/@keyframes dsh-spin/);
    expect(css).toMatch(/\.busy::before/);
    expect(css).toMatch(/\.table td\.empty-row/);
    expect(css).toMatch(/\.toast-error\s*\{[^}]*background:\s*var\(--oxide\)/);
    expect(css).toMatch(/\.toast-ok\s*\{/);
  });

  it("provides the shared layout and form classes the pages now use", () => {
    for (const name of [
      ".panel-title",
      ".panel-title-sub",
      ".subpanel-title",
      ".field-tight",
      ".field-sm",
      ".field-flex-2",
      ".filter-input",
      ".toolbar",
      ".stack-sm",
      ".stack-md",
      ".row-sm",
      ".row-between",
      ".table-actions",
      ".dialog-panel",
      ".rule",
      ".wrap-anywhere",
    ]) {
      const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      expect(css, `${name} is missing`).toMatch(new RegExp(escaped));
    }
  });

  it("right-aligns table action columns without forcing metadata columns right", () => {
    expect(css).toMatch(/\.table td\.table-actions\s*\{[^}]*text-align:\s*right/);
    expect(css).toMatch(/\.table td:last-child:not\(:only-child\):has\(> span\)/);
  });
});

describe("uniform form toolbars", () => {
  it("gives every uniform field one width and lets its caption wrap inside it", () => {
    expect(css).toMatch(/\.field-tight\.field-uniform\s*\{[^}]*grid-template-columns:\s*minmax\(\s*0/);
    for (const token of ["sm", "md", "lg"]) {
      expect(css, `data-width="${token}" has no field width`).toMatch(
        new RegExp(`\\.field-uniform\\[data-width="${token}"\\]\\s*\\{[^}]*width:\\s*\\d+px`),
      );
    }
  });

  it("lets a uniform field's control fill the field instead of the browser default", () => {
    const style = document.createElement("style");
    style.textContent = css;
    document.head.append(style);
    document.body.innerHTML = `
      <form class="row toolbar toolbar-end">
        <label class="field-tight field-uniform" data-width="sm">
          <span class="kicker">Severity</span>
          <select aria-label="Severity"><option>high</option></select>
        </label>
        <label class="field-tight field-uniform" data-width="sm">
          <span class="kicker">STRIDE</span>
          <input aria-label="STRIDE" />
        </label>
        <button class="btn" type="submit">Record threat</button>
      </form>
    `;
    const select = document.querySelector("select") as HTMLElement;
    const input = document.querySelector("input") as HTMLElement;
    expect(select).toBeInstanceOf(HTMLSelectElement);
    // A bare native input and a select must agree, and neither may keep the
    // browser's own width or the bare `select { min-width: 10em }` fallback.
    expect(getComputedStyle(select).width).toBe(getComputedStyle(input).width);
    expect(getComputedStyle(select).width).toBe("100%");
    expect(getComputedStyle(select).height).toBe("var(--control-height)");
    expect(parseFloat(getComputedStyle(input).minWidth)).toBe(0);
  });
});

describe("stylesheet structure", () => {
  it("keeps every brace paired, so a partial edit cannot silently void later rules", () => {
    const stripped = css.replace(/\/\*[\s\S]*?\*\//g, "").replace(/url\([^)]*\)/g, "");
    let depth = 0;
    let wentNegative = false;
    for (const char of stripped) {
      if (char === "{") depth += 1;
      if (char === "}") {
        depth -= 1;
        if (depth < 0) wentNegative = true;
      }
    }
    expect(wentNegative, "a closing brace appeared before its opening brace").toBe(false);
    expect(depth, "unbalanced braces in styles.css").toBe(0);
  });

  it("never leaves a declaration orphaned outside a rule block", () => {
    const lines = css.split("\n");
    const orphaned: string[] = [];
    let depth = 0;
    lines.forEach((line, index) => {
      const stripped = line
        .replace(/\/\*[\s\S]*?\*\//g, "")
        .replace(/url\([^)]*\)/g, "")
        .replace(/"[^"]*"/g, '""');
      const opens = (stripped.match(/\{/g) ?? []).length;
      const closes = (stripped.match(/\}/g) ?? []).length;
      const trimmed = stripped.trim();
      // A line ending in a comma is a continued selector, not a declaration.
      if (depth <= 0 && opens === 0 && closes === 0 && /^[a-z-]+\s*:/.test(trimmed) && !trimmed.endsWith(",")) {
        orphaned.push(`line ${index + 1}: ${line.trim()}`);
      }
      depth += opens - closes;
    });
    expect(orphaned, `declarations outside any rule: ${orphaned.join("; ")}`).toEqual([]);
  });
});

describe("print", () => {
  it("hides app chrome and unclips scroll containers when printing", () => {
    expect(css).toMatch(/@media print/);
    const printBlock = css.slice(css.indexOf("@media print"));
    expect(printBlock).toMatch(/\.topbar[\s\S]*?display:\s*none\s*!important/);
    expect(printBlock).toMatch(/\.inspector[\s\S]*?display:\s*none\s*!important/);
    expect(printBlock).toMatch(/\.pre,[\s\S]*?overflow:\s*visible/);
    expect(printBlock).toMatch(/@page\s*\{[^}]*margin:/);
  });
});

describe("inline link buttons and shared detail classes (2.0.47)", () => {
  it("renders btn-link as an inline text link rather than a control-height button", () => {
    expect(css).toMatch(/\.btn\.btn-link\s*\{[^}]*height:\s*auto/);
    expect(css).toMatch(/\.btn\.btn-link\s*\{[^}]*border:\s*0/);
    expect(css).toMatch(/\.btn\.btn-link\s*\{[^}]*text-decoration:\s*underline/);
    expect(css).toMatch(/\.btn\.btn-link\s*\{[^}]*color:\s*var\(--patina\)/);
  });

  it("defines the shared classes that replaced inline styles", () => {
    expect(css).toMatch(/\.permission-list\s*\{[^}]*max-height:\s*220px/);
    expect(css).toMatch(/\.row\.check-row\s*\{[^}]*align-items:\s*flex-start/);
    expect(css).toMatch(/\.pre-compact\s*\{[^}]*font-size:\s*var\(--text-xs\)/);
  });
});

describe("narrow workspace layout and requirements table (2.0.48)", () => {
  const narrow = css.slice(css.indexOf("2.0.48 narrow layout"));

  it("lets the stacked workspace page keep its height and scrolls the panel", () => {
    expect(narrow).toMatch(/@media \(max-width: 860px\)/);
    expect(narrow).toMatch(/\.workspace-body \{\s*grid-template-rows:\s*none/);
    expect(narrow).toMatch(/\.workspace-body > \.page \{\s*overflow:\s*visible/);
    expect(narrow).toMatch(/:has\(\.workspace-body\) \{\s*display:\s*block;\s*overflow-y:\s*auto/);
  });

  it("keeps requirement row actions on one line and the narrow table readable", () => {
    expect(css).toMatch(/\.requirements-page td\.table-actions \{\s*flex-wrap:\s*nowrap/);
    expect(narrow).toMatch(/\.requirements-page \.table \{\s*min-width:\s*760px/);
    expect(css).toMatch(/\.table td \{[^}]*overflow-wrap:\s*break-word/);
  });
});

describe("ATT&CK fit and requirements actions (2.0.49)", () => {
  const block = css.slice(css.indexOf("2.0.49 ATT&CK fit"));

  it("lets long attack-path summaries wrap on narrow screens so the matrix fits the panel", () => {
    expect(block).toMatch(
      /@media \(max-width: 860px\) \{\s*\/\*[\s\S]*?\.attack-path-list \.btn \{\s*white-space:\s*normal/,
    );
  });

  it("lets requirement row actions wrap below 1140px and keeps them on one line above", () => {
    expect(block).toMatch(
      /@media \(max-width: 1139px\) \{\s*\.requirements-page td\.table-actions \{\s*flex-wrap:\s*wrap/,
    );
    expect(css).toMatch(/\.requirements-page td\.table-actions \{\s*flex-wrap:\s*nowrap/);
  });
});

describe("control size and alignment (2.0.50)", () => {
  it("keeps the workspace tool strip on its own row under the tabs", () => {
    expect(css).toMatch(
      /\.workspace-chrome \.toolstrip \{\s*flex: 1 1 100%;\s*width: 100%;\s*border-left: 0;\s*border-top: 1px solid var\(--rule\)/,
    );
  });

  it("aligns the Integrations labelled rows with the bottom of the control", () => {
    const src = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "pages/admin/IntegrationsSection.tsx"), "utf8");
    expect(src.match(/className="row toolbar toolbar-end"/g) ?? []).toHaveLength(3);
  });

  it("declares the compact table button height once", () => {
    const rules = css.match(/^\.table \.btn \{[^}]*\}/gm) ?? [];
    expect(rules).toHaveLength(1);
    expect(rules[0]).toContain("height: var(--control-height-sm)");
  });

  it("gives canvas palette kit buttons the height of the other palette buttons", () => {
    expect(css).toMatch(/\.canvas-desk \.palette-kits \.btn \{[^}]*min-height: 34px;/);
  });

  it("keeps inline requirement link buttons as text links", () => {
    expect(css).toMatch(/\.btn\.btn-link \{[^}]*display: inline;/);
    expect(css).not.toMatch(/\.table \.btn\.btn-link \{/);
  });
});

describe("review fixes for control size and alignment (2.0.50)", () => {
  it("gives the remediation Finding and Title fields a wider shared size", () => {
    expect(css).toMatch(/\.field-tight\.field-uniform\[data-width="xl"\] \{\s*width: 400px;/);
    const src = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "pages/WorkspacePage.tsx"), "utf8");
    expect(src).toMatch(/data-width="xl">\s*<span className="kicker">Finding<\/span>/);
    expect(src).toMatch(/data-width="xl">\s*<span className="kicker">Title<\/span>\s*<input\s*aria-label="New remediation title"/);
  });

  it("matches the control notes width to the selects beside it", () => {
    expect(css).toMatch(/\.search\.control-notes \{\s*width: 320px;/);
  });

  it("makes stacked requirement fields and project actions fit a phone width", () => {
    const block = css.slice(css.indexOf("2.0.50 review"));
    expect(block).toMatch(/@media \(max-width: 620px\) \{[\s\S]*\.requirements-page form\.toolbar > \.field-uniform \{\s*width: 100%;/);
    expect(block).toMatch(/\.projects-page \.project-section-actions \{[^}]*max-width: 100%;/);
    expect(block).toMatch(/\.projects-page \.project-section > \.table-wrap > \.table tbody tr,\s*\.projects-page \.project-members > \.table-wrap > \.table tbody tr \{\s*display: flex;\s*flex-wrap: wrap;/);
    expect(block).toMatch(/content: attr\(data-label\);/);
  });
});
