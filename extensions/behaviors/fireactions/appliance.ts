/** Fail-closed appliance prerequisite inspection, not a provisioning claim. @module */
import { z } from "npm:zod@4.1.12";
import { createHash } from "node:crypto";
import { createReadStream } from "node:fs";

/** Immutable disk and source identity, supplied by a reviewed release record. */
export const Release = z.strictObject({
  sourceRevision: z.string().regex(/^[0-9a-f]{40}$/),
  assetId: z.string().min(1),
  sha256: z.string().regex(/^[0-9a-f]{64}$/),
  localDisk: z.string().min(1),
  updateFlake: z.string().regex(/^[^\s]+#[^\s]+$/),
});
/** Nonsecret inputs only. Connection credentials belong to upstream vault-backed definitions. */
export const Config = z.strictObject({
  nodeBehavior: z.string().min(1),
  vmBehavior: z.string().min(1),
  vmid: z.number().int().min(100),
  vmName: z.string().regex(/^[a-z][a-z0-9-]{0,62}$/),
  owner: z.string().uuid(),
  cores: z.number().int().positive(),
  memoryMiB: z.number().int().positive(),
  osDiskGiB: z.number().int().positive(),
  diskStorage: z.string().min(1),
  network: z.strictObject({
    mode: z.literal("existing-isolated"),
    bridge: z.string().regex(/^(?!vmbr0$)[a-zA-Z][a-zA-Z0-9_-]{0,14}$/),
    isolationEvidence: z.string().min(1),
    dhcpEvidence: z.string().min(1),
    operatorRouteEvidence: z.string().min(1),
  }),
  release: Release,
});
interface Context {
  globalArgs: z.infer<typeof Config>;
  runModel: (options: {
    definition: string;
    method: string;
    arguments?: Record<string, unknown>;
  }) => Promise<
    { ok: true; resources: unknown[] } | {
      ok: false;
      error: { message: string };
    }
  >;
  writeResource: (
    spec: string,
    name: string,
    data: unknown,
  ) => Promise<unknown>;
}
/** Stream the file on every invocation; filename/cache presence is never verification. */
export async function verifyDisk(
  release: z.infer<typeof Release>,
): Promise<string> {
  const r = Release.parse(release);
  const hash = createHash("sha256");
  for await (const chunk of createReadStream(r.localDisk)) hash.update(chunk);
  const actual = hash.digest("hex");
  if (actual !== r.sha256) {
    throw new Error("Disk checksum mismatch; no staging permitted");
  }
  return actual;
}
/** Execute only read-only dependency methods; do not persist their potentially sensitive output. */
export async function inspect(context: Context): Promise<void> {
  const c = Config.parse(context.globalArgs);
  for (
    const call of [
      { definition: c.nodeBehavior, method: "clusterHealth" },
      {
        definition: c.nodeBehavior,
        method: "permissions",
        arguments: { path: `/vms/${c.vmid}` },
      },
      { definition: c.nodeBehavior, method: "listGuests" },
    ]
  ) {
    const result = await context.runModel(call);
    // Do not echo dependency messages: they can contain transport/server payloads.
    if (!result.ok) {
      throw new Error(
        `Prerequisite ${call.method} failed; inspect its secured run`,
      );
    }
  }
}
/** Planning-only behavior. Missing APIs deliberately block before the first remote write. */
export const behavior = {
  type: "@mickmister/fireactions/appliance",
  version: "2026.12.12.1",
  globalArguments: Config,
  resources: {
    release: {
      description:
        "Locally verified immutable disk identity, not remote staging or source attestation",
      schema: z.strictObject({
        sourceRevision: z.string(),
        assetId: z.string(),
        sha256: z.string(),
      }),
      lifetime: "infinite",
      garbageCollection: 10,
    },
  },
  methods: {
    inspect: {
      description:
        "Read dependency inventory and permissions; does not certify isolation, health or grants",
      arguments: z.object({}),
      execute: async (_args: Record<string, never>, context: Context) => {
        await inspect(context);
        return { dataHandles: [] };
      },
    },
    verifyRelease: {
      description:
        "Stream and check exact local disk against operator-reviewed release digest",
      arguments: z.object({}),
      execute: async (_args: Record<string, never>, context: Context) => {
        const c = Config.parse(context.globalArgs);
        const sha256 = await verifyDisk(c.release);
        const handle = await context.writeResource(
          "release",
          "verified-local-disk",
          {
            sourceRevision: c.release.sourceRevision,
            assetId: c.release.assetId,
            sha256,
          },
        );
        return { dataHandles: [handle] };
      },
    },
    requireProvisioningSupport: {
      description:
        "Always stop: SDN validation, provenance-safe staging/create and guest injection adapters not implemented",
      arguments: z.object({}),
      execute: (_args: Record<string, never>, _context: Context) => {
        throw new Error(
          "PROVISIONING_BLOCKED: need reviewed SDN/isolation verification, checksum/provenance staging, exact-VMID nondeleting lifecycle, and bounded guest-agent injection/readiness adapters. No remote write performed.",
        );
      },
    },
  },
};
