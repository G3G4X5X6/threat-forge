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
