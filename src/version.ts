// Single source of truth for the CLI version. Reads package.json at runtime
// so User-Agent strings, --version output, and the consent banner all stay
// pinned to whatever is published.

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

let cached: string | undefined;

export function getVersion(): string {
  if (cached) return cached;
  try {
    const here = dirname(fileURLToPath(import.meta.url));
    // src/version.ts -> ../package.json (when run via tsx)
    // dist/version.js -> ../package.json (after build)
    const pkgPath = join(here, "..", "package.json");
    const pkg = JSON.parse(readFileSync(pkgPath, "utf8")) as { version?: string };
    cached = pkg.version ?? "0.0.0-unknown";
  } catch {
    cached = "0.0.0-unknown";
  }
  return cached;
}
