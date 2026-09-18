import { describe, expect, it } from "vitest";
import { classifyCanvasHotkey } from "./hotkeys";

function event(init: {
  key: string;
  ctrlKey?: boolean;
  metaKey?: boolean;
  shiftKey?: boolean;
  tag?: string;
  contentEditable?: boolean;
}) {
  const target = document.createElement(init.tag ?? "div");
  if (init.contentEditable) target.setAttribute("contenteditable", "true");
  return {
    key: init.key,
    ctrlKey: Boolean(init.ctrlKey),
    metaKey: Boolean(init.metaKey),
    shiftKey: Boolean(init.shiftKey),
    target,
  };
}

describe("canvas hotkeys", () => {
  it("treats Ctrl+C and Meta+C as copy, not connect", () => {
    expect(classifyCanvasHotkey(event({ key: "c", ctrlKey: true }))).toBe("copy");
    expect(classifyCanvasHotkey(event({ key: "C", metaKey: true }))).toBe("copy");
  });

  it("keeps bare C as connect and bare V as select", () => {
    expect(classifyCanvasHotkey(event({ key: "c" }))).toBe("connect-tool");
    expect(classifyCanvasHotkey(event({ key: "v" }))).toBe("select-tool");
  });

  it("treats Ctrl+V as paste", () => {
    expect(classifyCanvasHotkey(event({ key: "v", ctrlKey: true }))).toBe("paste");
  });

  it("maps undo and redo chords", () => {
    expect(classifyCanvasHotkey(event({ key: "z", ctrlKey: true }))).toBe("undo");
    expect(classifyCanvasHotkey(event({ key: "z", ctrlKey: true, shiftKey: true }))).toBe("redo");
    expect(classifyCanvasHotkey(event({ key: "y", ctrlKey: true }))).toBe("redo");
    expect(classifyCanvasHotkey(event({ key: "z", metaKey: true }))).toBe("undo");
  });

  it("ignores editor chords inside fields", () => {
    expect(classifyCanvasHotkey(event({ key: "c", ctrlKey: true, tag: "textarea" }))).toBe("ignore");
    expect(classifyCanvasHotkey(event({ key: "z", ctrlKey: true, tag: "input" }))).toBe("ignore");
    expect(classifyCanvasHotkey(event({ key: "v", ctrlKey: true, tag: "select" }))).toBe("ignore");
    expect(classifyCanvasHotkey(event({ key: "c", ctrlKey: true, contentEditable: true }))).toBe("ignore");
  });
});
