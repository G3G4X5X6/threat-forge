/**
 * Architecture / code-assist import picker.
 *
 * HTML \`accept\` only understands extensions and MIME types. Extensionless names
 * such as \`Dockerfile\` cannot be listed, and a narrow extension list greys them out.
 * Leave accept unset so the OS picker allows those files; the server still rejects
 * unrecognized formats and drafts require a human commit.
 */
export const ARCHITECTURE_IMPORT_ACCEPT: string | undefined = undefined;

export const ARCHITECTURE_IMPORT_HINT =
  "OpenAPI, Dockerfile, Kubernetes YAML, Threat Dragon JSON, CycloneDX/SPDX SBOM, architecture YAML/JSON/Markdown/HTML/PDF";

/** Apply the product's import accept policy to a file input. */
export function applyArchitectureImportAccept(input: HTMLInputElement): void {
  if (ARCHITECTURE_IMPORT_ACCEPT) {
    input.accept = ARCHITECTURE_IMPORT_ACCEPT;
  } else {
    input.removeAttribute("accept");
  }
}
