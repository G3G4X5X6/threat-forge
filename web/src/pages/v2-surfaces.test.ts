import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const dir = dirname(fileURLToPath(import.meta.url));
const read = (name: string) => readFileSync(join(dir, name), "utf8");
const workspace = read("WorkspacePage.tsx");
const agent = read("workspace/AgentPanel.tsx");
const collab = read("workspace/CollabPresence.tsx");
const integrations = read("admin/IntegrationsSection.tsx");
const api = read("../api.ts");

describe("Threat Forge 2.0 workspace surfaces", () => {
  it("exposes the advisory agent panel from the workspace", () => {
    expect(workspace).toContain('value="agent"');
    expect(workspace).toContain("AgentPanel");
    expect(agent).toContain("listAgentSessions");
    expect(agent).toContain("agentMessage");
    expect(agent).toContain("Advisory only");
    expect(agent).toContain("does not invent Evidence");
    expect(api).toContain("listAgentSessions");
    expect(api).toContain("listAgentMessages");
  });

  it("wires collaboration presence heartbeat and SSE refresh", () => {
    expect(workspace).toContain("useCollabPresence");
    expect(workspace).toContain("CollaboratorsStrip");
    expect(collab).toContain("subscribeCollabEvents");
    expect(collab).toContain("heartbeatPresence");
    expect(collab).toContain("not CRDT");
    expect(workspace).not.toContain("This is not real-time collaborative editing.");
    expect(api).toContain("subscribeCollabEvents");
  });

  it("gives admins a connector dry-run surface", () => {
    expect(integrations).toContain("createConnector");
    expect(integrations).toContain("dryRunFindingIssue");
    expect(integrations).toContain("createFindingIssue");
    expect(integrations).toContain("Create issue");
    expect(integrations).toContain("Update issue");
    expect(integrations).toContain("secret reference");
    expect(integrations).toContain("THREAT_FORGE_SECRET_");
    expect(api).toContain("listConnectors");
    expect(api).toContain("createFindingIssue");
    expect(api).toContain("updateFindingIssue");
    expect(api).toContain("dryRunRemediationIssue");
  });
});
