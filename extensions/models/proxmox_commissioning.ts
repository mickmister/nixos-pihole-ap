import { z } from "npm:zod@4.1.12";
import {
  nodePath,
  ProxmoxConnectionArgs,
  pveCall,
  resolveAuth,
} from "../../.swamp/pulled-extensions/@dmc/proxmox/models/lib/proxmox.ts";

type Connection = z.infer<typeof ProxmoxConnectionArgs>;
interface Context {
  globalArgs: Connection;
  writeResource: (spec: string, name: string, data: unknown) => Promise<unknown>;
}

export const extension = {
  type: "@dmc/proxmox/node",
  version: "2026.12.10.1",
  resources: {
    commissioningPreflight: {
      description: "Read-only commissioning inventory: host, storage, bridges and next VMID",
      schema: z.object({
        node: z.string(),
        checkedAt: z.string(),
        checks: z.array(z.object({
          name: z.string(),
          succeeded: z.boolean(),
          data: z.unknown(),
          error: z.string().nullable(),
        })),
      }),
      lifetime: "infinite",
      garbageCollection: 10,
    },
  },
  methods: [{
    commissioningPreflight: {
      description: "Read host status, storage capacity, network bridges, CPU capabilities and next VMID without changing Proxmox. Individual unavailable checks are recorded.",
      arguments: z.object({}),
      execute: async (_args: unknown, context: Context) => {
        const conn = context.globalArgs;
        const auth = await resolveAuth(conn);
        const paths = [
          ["status", nodePath(conn, "/status")],
          ["storage", nodePath(conn, "/storage")],
          ["network", nodePath(conn, "/network")],
          ["cpuCapabilities", nodePath(conn, "/capabilities/qemu/cpu")],
          ["nextVmid", `${conn.apiUrl}/api2/json/cluster/nextid`],
        ];
        const checks = await Promise.all(paths.map(async ([name, url]) => {
          try {
            const data = await pveCall(conn, auth, "GET", url, `Read ${name}`);
            return { name, succeeded: true, data, error: null };
          } catch (error) {
            return { name, succeeded: false, data: null, error: String(error) };
          }
        }));
        const handle = await context.writeResource(
          "commissioningPreflight", "commissioning-preflight", {
            node: conn.node,
            checkedAt: new Date().toISOString(),
            checks,
          },
        );
        return { dataHandles: [handle] };
      },
    },
  }],
};
