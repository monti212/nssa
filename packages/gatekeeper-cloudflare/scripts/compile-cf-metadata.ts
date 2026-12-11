 import { createHash } from "node:crypto";
 import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
 import { dirname, resolve } from "node:path";
 import { fileURLToPath } from "node:url";
import { compileConfiguratorUiModules } from "./configurator-compiler.ts";
import {
  compileWithForge,
  renderCompiledCatalogModule,
} from "./forge-compiler.ts";
import type { GatekeeperOverlayDocument } from "../src/metadata/overlay-policy.ts";

/** Known upstream Cloudflare OpenAPI duplicate-method collisions skipped before `@cloudflare/forge` parse. */
const CLOUDFLARE_OPENAPI_COLLISIONS: ReadonlyArray<readonly [string, string]> = [
  ["/accounts/{account_id}/cloudforce-one/v2/requests/{project_type}", "get"],
  ["/accounts/{account_id}/gateway/configuration", "put"],
  ["/accounts/{account_id}/realtime/kit/{app_id}/webhooks/{webhook_id}", "delete"],
  ["/accounts/{account_id}/stream/webhook", "get"],
  ["/accounts/{account_id}/stream/webhook", "put"],
];
 const PINNED_OPENAPI_SHA256 =
   "35b75159036c2176e2193034017c9dd0622c63ec1f72569fe8853cf12397738d";
 const PKG_DIR = resolve(dirname(fileURLToPath(import.meta.url)), "..");
 const cliArgs = process.argv.slice(2);
 const allowUnpinned = cliArgs.includes("--allow-unpinned");
 const positionalPath = cliArgs.find((arg) => !arg.startsWith("--"));
 const openApiPath =
   positionalPath ?? process.env["CF_OPENAPI_PATH"] ?? process.env["CF_OPENAPI_SPEC"];
 if (!openApiPath) {
   console.error(
     "Usage: pnpm --filter @gadgets/cloudflare-gatekeeper run compile:metadata -- <path-to-cloudflare-openapi.json>\n" +
       `  (or set CF_OPENAPI_PATH to cloudflare/api-schemas openapi.json, sha256 ${PINNED_OPENAPI_SHA256})`,
   );
   process.exit(2);
 }
const OVERLAY_PATH = resolve(PKG_DIR, "overlays/cf-gatekeeper.policy.json");
 const OUTPUT_PATH = resolve(PKG_DIR, "src/metadata/generated/cf-catalog.ts");
 const PKG_JSON_PATH = resolve(PKG_DIR, "package.json");
const pkgJson = JSON.parse(readFileSync(PKG_JSON_PATH, "utf8")) as {
  devDependencies?: Record<string, string>;
};
const forgePackageVersion = (pkgJson.devDependencies?.["@cloudflare/forge"] ?? "0.3.0").replace(
  /^[~^]/,
  "",
);

 const openApiRaw = readFileSync(openApiPath);
 if (!allowUnpinned) {
   const actualSha = createHash("sha256").update(openApiRaw).digest("hex");
   if (actualSha !== PINNED_OPENAPI_SHA256) {
     throw new Error(
       `OpenAPI spec SHA-256 mismatch for ${openApiPath}: expected ${PINNED_OPENAPI_SHA256}, got ${actualSha} (pass --allow-unpinned when upgrading package.json + catalog together).`,
     );
   }
 }
 const openApiDoc = JSON.parse(openApiRaw.toString("utf8")) as Record<string, unknown>;
const overlay = JSON.parse(readFileSync(OVERLAY_PATH, "utf8")) as GatekeeperOverlayDocument;

const catalog = compileWithForge(openApiDoc, overlay, {
  forgePackageVersion,
  openApiCollisions: CLOUDFLARE_OPENAPI_COLLISIONS,
});
const source = renderCompiledCatalogModule(catalog, {
  regenerateCommand: "pnpm --filter @gadgets/cloudflare-gatekeeper compile:metadata",
  schemaImportPath: "../overlay-policy",
  slicesExportName: "CF_SLICES",
  operationsExportName: "CF_OPERATIONS",
  actionsExportName: "CF_ACTIONS",
});
for (let i = 0; i < source.length; i++) {
  const code = source.charCodeAt(i);
  if (code > 0xff) {
    throw new Error(
      `Generated metadata catalog contains non-Latin1 code point U+${code.toString(16)} at offset ${i}.`,
    );
  }
}

mkdirSync(dirname(OUTPUT_PATH), { recursive: true });
writeFileSync(OUTPUT_PATH, source, "utf8");
const configuratorModules = compileConfiguratorUiModules(catalog, {
  regenerateCommand: "pnpm --filter @gadgets/cloudflare-gatekeeper run compile:metadata",
  typesImportPath: "./cloudflare-configurator-types",
  grantConstantName: "WORKER_ADMIN_GRANT",
  grantHandlerName: "grantWorkerAdminAccess",
});
for (const mod of configuratorModules) {
  for (let i = 0; i < mod.source.length; i++) {
    const code = mod.source.charCodeAt(i);
    if (code > 0x7f) {
      throw new Error(
        `Generated configurator module ${mod.fileName} contains non-ASCII code point U+${code.toString(16)} at offset ${i}.`,
      );
    }
  }
  const modPath = resolve(PKG_DIR, "src/configurator", mod.fileName);
  mkdirSync(dirname(modPath), { recursive: true });
  writeFileSync(modPath, mod.source, "utf8");
}

console.log(
  `Compiled ${catalog.provenance.overlaidOperations} Cloudflare operations, ${catalog.provenance.compiledActions} Gatekeeper actions, and ${configuratorModules.length} configurator UIs across ${catalog.provenance.compiledSlices} slices via ${catalog.provenance.forgePackage} (${catalog.provenance.totalForgeMethods} Forge methods, ${catalog.provenance.totalConfirmationMethods} upstream confirmations, ${catalog.provenance.totalHiddenMethods} hidden) -> ${OUTPUT_PATH}`,
);
