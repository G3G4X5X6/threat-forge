import { act } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, describe, expect, it } from "vitest";

import { useRecordSnapshot } from "./record-snapshot";

type Row = { id: string; status: string };

declare global {
  var IS_REACT_ACT_ENVIRONMENT: boolean;
}
globalThis.IS_REACT_ACT_ENVIRONMENT = true;

function Harness({
  record,
  signature,
  sink,
}: {
  record: Row | null;
  signature: string;
  sink: { current: Row | null };
}) {
  sink.current = useRecordSnapshot(record, signature);
  return null;
}

const mounted: Array<() => void> = [];
afterEach(() => {
  while (mounted.length) mounted.pop()?.();
});

function mount() {
  const container = document.createElement("div");
  const root = createRoot(container);
  mounted.push(() => act(() => root.unmount()));
  return root;
}

describe("useRecordSnapshot", () => {
  it("keeps the reference stable while the signature is unchanged", () => {
    const root = mount();
    const sink: { current: Row | null } = { current: null };
    const first: Row = { id: "r1", status: "open" };
    act(() => root.render(<Harness record={first} signature="r1|open" sink={sink} />));
    expect(sink.current).toBe(first);

    // A refetch returns a new object for the same row: the snapshot must not change, or the
    // editor-seeding effect would re-run and discard unsaved input.
    const refetched: Row = { id: "r1", status: "open" };
    act(() => root.render(<Harness record={refetched} signature="r1|open" sink={sink} />));
    expect(sink.current).toBe(first);
    expect(sink.current).not.toBe(refetched);
  });

  it("adopts the record as soon as the signature changes", () => {
    const root = mount();
    const sink: { current: Row | null } = { current: null };
    act(() => root.render(<Harness record={{ id: "r1", status: "open" }} signature="r1|open" sink={sink} />));

    const changed: Row = { id: "r1", status: "in_progress" };
    act(() => root.render(<Harness record={changed} signature="r1|in_progress" sink={sink} />));
    expect(sink.current).toBe(changed);

    // Selecting another record also changes the signature.
    const other: Row = { id: "r2", status: "open" };
    act(() => root.render(<Harness record={other} signature="r2|open" sink={sink} />));
    expect(sink.current).toBe(other);
  });

  it("reports no selection as null and recovers", () => {
    const root = mount();
    const sink: { current: Row | null } = { current: null };
    act(() => root.render(<Harness record={{ id: "r1", status: "open" }} signature="r1|open" sink={sink} />));
    expect(sink.current).not.toBeNull();

    act(() => root.render(<Harness record={null} signature="" sink={sink} />));
    expect(sink.current).toBeNull();

    const again: Row = { id: "r1", status: "open" };
    act(() => root.render(<Harness record={again} signature="r1|open" sink={sink} />));
    expect(sink.current).toBe(again);
  });
});
