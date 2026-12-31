import { describe, expect, it } from "vitest";
import {
  ARCHITECTURE_IMPORT_ACCEPT,
  ARCHITECTURE_IMPORT_HINT,
  applyArchitectureImportAccept,
} from "./import-accept";

describe("architecture import accept", () => {
  it("does not restrict the picker to extensions that exclude Dockerfile", () => {
    expect(ARCHITECTURE_IMPORT_ACCEPT).toBeUndefined();
    expect(ARCHITECTURE_IMPORT_HINT.toLowerCase()).toContain("dockerfile");
    expect(ARCHITECTURE_IMPORT_HINT.toLowerCase()).toContain("threat dragon");
    expect(ARCHITECTURE_IMPORT_HINT.toLowerCase()).toContain("cyclonedx");
  });

  it("clears accept on the file input so extensionless names stay selectable", () => {
    const input = document.createElement("input");
    input.type = "file";
    input.accept = ".yaml,.yml,.json";
    applyArchitectureImportAccept(input);
    expect(input.getAttribute("accept")).toBeNull();
  });
});
