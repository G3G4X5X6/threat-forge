import { describe, expect, it } from "vitest";
import { toWrite, type Architecture } from "./api";

describe("architecture projection", () => {
  it("round-trips element positions into the write payload", () => {
    const arch: Architecture = {
      elements: [
        {
          id: "api",
          type: "process",
          name: "API",
          position_x: 120,
          position_y: 40,
          width: 180,
          height: 72,
          tags_json: "[]",
          properties_json: "{\"internet_exposed\":true}",
        },
      ],
      flows: [],
      boundaries: [],
      memberships: [],
    };
    const write = toWrite(arch);
    expect(write.elements[0]?.position).toEqual({ x: 120, y: 40 });
    expect(write.elements[0]?.properties).toEqual({ internet_exposed: true });
  });
});
