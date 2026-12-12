// deno-lint-ignore-file no-explicit-any
/** Existing isolated SDN appliance installer. No managed-network or arbitrary guest command API.
 * API JSON is checked at use sites; unknown fields are not persisted. */
import { z } from "npm:zod@4.1.12";
import { createHash } from "node:crypto";
import { createReadStream } from "node:fs";
import { Api, Connection, validateConnection } from "./transport.ts";
const id = z.string().regex(/^[A-Za-z][A-Za-z0-9_-]{0,14}$/);
export const Release = z.strictObject({
  sourceRevision: z.string().regex(/^[0-9a-f]{40}$/),
  assetId: z.string().min(1),
  sha256: z.string().regex(/^[0-9a-f]{64}$/),
  localDisk: z.string().regex(/^\/[A-Za-z0-9/_.-]+\.qcow2$/),
  virtualSizeGiB: z.number().int().positive(),
  updateFlake: z.string().regex(/^[^\s]+#[^\s]+$/),
  bootstrapContract: z.literal("fireactions-management0-v1"),
  // Digest-bound public build record, independently reviewed before invoking the installer.
  buildRecord: z.strictObject({
    sha256: z.string().regex(/^[0-9a-f]{64}$/),
    sourceRevision: z.string().regex(/^[0-9a-f]{40}$/),
    updateFlake: z.string(),
    managementInterface: z.literal("management0"),
    contract: z.literal("fireactions-management0-v1"),
  }),
});
export const Config = z.strictObject({
  connection: Connection,
  vmid: z.number().int().min(100).max(999999999),
  vmName: z.string().regex(/^[a-z][a-z0-9-]{0,62}$/),
  owner: z.string().uuid(),
  cores: z.number().int().min(1).max(128),
  memoryMiB: z.number().int().min(512),
  osDiskGiB: z.number().int().positive(),
  diskStorage: id,
  importStorage: id,
  publicKey: z.string().regex(/^ssh-ed25519 [A-Za-z0-9+/]{68}=?$/),
  network: z.strictObject({
    mode: z.literal("existing-isolated"),
    vnet: id.refine((v) => v !== "vmbr0"),
    zone: id,
    subnet: z.string().min(1),
    dhcpServer: z.literal("dnsmasq"),
    gateway: z.ipv4(),
    snat: z.literal(1),
    policyRulesSha256: z.string().regex(/^[0-9a-f]{64}$/),
    operatorCidr: z.cidrv4(),
    // Canonical API snapshot hash; approval is not an API proof of packet isolation.
    revision: z.string().regex(/^[0-9a-f]{64}$/),
    approval: z.strictObject({
      revision: z.string().regex(/^[0-9a-f]{64}$/),
      approvedBy: z.string().min(1),
      operatorRoute: z.string().min(1),
      isolationPolicy: z.string().min(1),
    }),
  }),
  release: Release,
});
export type Settings = z.infer<typeof Config>;
export function digest(value: unknown): string {
  const canonical = (v: any): any =>
    Array.isArray(v)
      ? v.map(canonical)
      : v && typeof v === "object"
      ? Object.fromEntries(
        Object.keys(v).sort().map((k) => [k, canonical(v[k])]),
      )
      : v;
  return createHash("sha256").update(JSON.stringify(canonical(value))).digest(
    "hex",
  );
}
export async function verifyDisk(
  release: z.infer<typeof Release>,
): Promise<string> {
  const hash = createHash("sha256");
  for await (const chunk of createReadStream(release.localDisk)) {
    hash.update(chunk);
  }
  if (hash.digest("hex") !== release.sha256) {
    throw new Error("Disk checksum mismatch; staging refused");
  }
  return release.sha256;
}
export function settings(input: unknown): Settings {
  let c: Settings;
  try {
    c = Config.parse(input);
  } catch {
    throw new Error("Invalid installer configuration (values suppressed)");
  }
  validateConnection(c.connection);
  const r = c.release, b = r.buildRecord;
  if (
    b.sha256 !== r.sha256 || b.sourceRevision !== r.sourceRevision ||
    b.updateFlake !== r.updateFlake || c.osDiskGiB <= r.virtualSizeGiB
  ) throw new Error("Release/bootstrap evidence mismatch or no OS expansion");
  if (c.network.approval.revision !== c.network.revision) {
    throw new Error("Isolation approval revision mismatch");
  }
  // Decode wire key: prohibit malformed or option-bearing authorized_keys records.
  const raw = Uint8Array.from(
    atob(c.publicKey.split(" ")[1]),
    (c) => c.charCodeAt(0),
  );
  if (
    raw.length !== 51 || new DataView(raw.buffer).getUint32(0) !== 11 ||
    new TextDecoder().decode(raw.slice(4, 15)) !== "ssh-ed25519" ||
    new DataView(raw.buffer).getUint32(15) !== 32
  ) throw new Error("Invalid Ed25519 key");
  return c;
}
export interface Remote {
  request(
    method: string,
    path: string,
    fields?: Record<string, string | number | string[]>,
    upload?: { file: string; filename: string; sha256: string },
  ): Promise<any>;
  task(upid: unknown): Promise<void>;
}
export class Installer {
  readonly c: Settings;
  readonly base: string;
  readonly marker: string;
  constructor(
    input: unknown,
    readonly api: Remote,
    private sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms)),
  ) {
    this.c = settings(input);
    this.base = `/nodes/${this.c.connection.node}`;
    // Connection secrets/local filenames never enter marker, resources or errors.
    const { connection: _connection, publicKey, release, ...plan } = this.c;
    const { localDisk: _localDisk, ...identity } = release;
    this.marker =
      `fireactions-v1 owner=${this.c.owner} release=${release.sha256} config=${
        digest({ plan, identity, key: digest(publicKey) })
      }`;
  }
  async network(): Promise<void> {
    const n = this.c.network;
    const [
      v,
      zone,
      subnet,
      nodeZones,
      permissions,
      policy,
      policyOptions,
    ] = await Promise.all([
      this.api.request("GET", `/cluster/sdn/vnets/${n.vnet}`),
      this.api.request("GET", `/cluster/sdn/zones/${n.zone}`),
      this.api.request(
        "GET",
        `/cluster/sdn/vnets/${n.vnet}/subnets/${encodeURIComponent(n.subnet)}`,
      ),
      this.api.request("GET", `${this.base}/sdn/zones`),
      this.api.request("GET", "/access/permissions"),
      this.api.request("GET", `/cluster/sdn/vnets/${n.vnet}/firewall/rules`),
      this.api.request("GET", `/cluster/sdn/vnets/${n.vnet}/firewall/options`),
    ]);
    const backend = zone.dhcp;
    const pending = [v, zone, subnet].filter((x) =>
      x.state || (x.pending && Object.keys(x.pending).length)
    );
    if (
      !nodeZones.some((x: any) => x.zone === n.zone && x.status === "available")
    ) throw new Error("Node SDN zone unavailable");
    if (
      !v || !zone || !subnet || !backend || v.zone !== n.zone ||
      zone.type !== "simple" || zone.dhcp !== n.dhcpServer ||
      backend !== "dnsmasq" || subnet.gateway !== n.gateway ||
      Number(subnet.snat) !== 1 ||
      !Array.isArray(subnet["dhcp-range"]) || !subnet["dhcp-range"].length ||
      !subnet["dhcp-range"].every((r: unknown) =>
        typeof r === "string" &&
        /^start-address=[0-9.]+,end-address=[0-9.]+$/.test(r)
      ) || !Array.isArray(pending) || pending.length !== 0
    ) throw new Error("SDN configuration/prerequisites not verified");
    if (
      Number(policyOptions.enable) !== 1 ||
      policyOptions.policy_forward !== "DROP" ||
      digest(policy) !== n.policyRulesSha256 ||
      !policy.some((r: any) =>
        Number(r.enable) === 1 && r.action === "ACCEPT" &&
        r.source === n.operatorCidr
      )
    ) throw new Error("Isolation/operator-route policy not present");
    if (
      !permissions || !permissions[`/vms/${this.c.vmid}`]?.["VM.Allocate"] ||
      !permissions[`/sdn/zones/${n.zone}/${n.vnet}`]?.["SDN.Use"] ||
      !permissions[`/storage/${this.c.diskStorage}`]
        ?.["Datastore.AllocateSpace"] ||
      !permissions[`/storage/${this.c.importStorage}`]
        ?.["Datastore.AllocateTemplate"] ||
      ![
        "VM.Config.Disk",
        "VM.Config.Network",
        "VM.Config.Options",
        "VM.Config.CPU",
        "VM.Config.Memory",
        "VM.PowerMgmt",
        "VM.GuestAgent.Unrestricted",
      ].every((p) => permissions[`/vms/${this.c.vmid}`]?.[p])
    ) throw new Error("Required effective ACLs missing");
    if (
      digest({
        vnet: v,
        zone,
        subnet,
        backend,
        pending,
        policy,
        policyOptions,
      }) !== n.revision
    ) {
      throw new Error(
        "Network revision changed; external isolation/route approval must be renewed",
      );
    }
    const interfaces = await this.api.request("GET", `${this.base}/network`);
    const node = Array.isArray(interfaces)
      ? interfaces.find((i: any) => i.iface === n.vnet)
      : undefined;
    if (!node?.active || !["bridge", "OVSBridge"].includes(node.type)) {
      throw new Error("SDN vnet not active on node");
    }
  }
  desired(): Record<string, string | number> {
    const c = this.c;
    return {
      name: c.vmName,
      description: this.marker,
      bios: "seabios",
      machine: "pc-i440fx-9.2",
      cpu: "host",
      cores: c.cores,
      memory: c.memoryMiB,
      balloon: 0,
      agent: "1",
      onboot: 0,
      net0: `virtio,bridge=${c.network.vnet},firewall=1`,
      boot: "order=virtio0",
      ostype: "l26",
    };
  }
  async current(expectedGiB = this.c.osDiskGiB): Promise<any | undefined> {
    const inventory = await this.api.request(
      "GET",
      "/cluster/resources?type=vm",
    );
    const entries = inventory.filter((x: any) =>
      Number(x.vmid) === this.c.vmid
    );
    if (!entries.length) return undefined;
    if (
      entries.length !== 1 || entries[0].node !== this.c.connection.node ||
      entries[0].type !== "qemu"
    ) throw new Error("VMID conflict; no adoption");
    const config = await this.api.request(
      "GET",
      `${this.base}/qemu/${this.c.vmid}/config`,
    );
    for (const [k, v] of Object.entries(this.desired())) {
      if (k === "net0") {
        if (
          !new RegExp(
            `^virtio=[A-Fa-f0-9:]{17},bridge=${this.c.network.vnet},firewall=1$`,
          ).test(config[k])
        ) throw new Error("Owned VM network mismatch");
      } else if (String(config[k]) !== String(v)) {
        throw new Error("VM ownership/configuration mismatch; no writes");
      }
    }
    if (
      Object.keys(config).some((k) =>
        /^(net[1-9]|ide\d|sata\d|scsi\d|virtio[1-9]|unused\d|hostpci\d|hookscript|args|lock|pending)/
          .test(k)
      )
    ) throw new Error("Unexpected/partial VM resources");
    const disk = String(config.virtio0 || "");
    if (
      !new RegExp(
        `^${this.c.diskStorage}:(?:${this.c.vmid}/)?vm-${this.c.vmid}-disk-[0-9]+(?:\\.(?:raw|qcow2))?(?:,|$)`,
      ).test(disk) ||
      !disk.split(",").includes(`size=${expectedGiB}G`)
    ) {
      throw new Error(
        "Partial or mismatched OS disk; retained without cleanup",
      );
    }
    const volumes = await this.api.request(
      "GET",
      `${this.base}/storage/${this.c.diskStorage}/content?vmid=${this.c.vmid}`,
    );
    const volid = disk.split(",")[0];
    if (
      !volumes.some((v: any) =>
        v.volid === volid && Number(v.size) === expectedGiB * 1024 ** 3
      )
    ) throw new Error("Actual storage volume size/identity mismatch");
    const pending = await this.api.request(
      "GET",
      `${this.base}/qemu/${this.c.vmid}/pending`,
    );
    if (pending.some((x: any) => x.pending !== undefined || x.delete)) {
      throw new Error("Pending VM changes; no writes");
    }
    return config;
  }
  async guard(): Promise<void> {
    await this.network();
    if (!await this.current()) throw new Error("Owned VM missing");
  }
  async stage(): Promise<string> {
    await verifyDisk(this.c.release);
    await this.network();
    if (await this.current()) {
      throw new Error("Staging requires absent exact VMID");
    }
    const filename = `fa-${this.c.owner}-${this.c.release.sha256}.qcow2`,
      storage = this.c.importStorage;
    const content = await this.api.request(
      "GET",
      `${this.base}/storage/${storage}/content`,
    );
    if (content.some((x: any) => x.volid === `${storage}:import/${filename}`)) {
      throw new Error(
        "Existing staged artifact cannot be independently hashed by this API; refusing reuse",
      );
    }
    const storageConfig = await this.api.request("GET", `/storage/${storage}`);
    if (
      storageConfig.type !== "dir" ||
      !String(storageConfig.content).split(",").includes("import")
    ) throw new Error("Storage lacks checksum import-upload support");
    await this.api.task(
      await this.api.request(
        "POST",
        `${this.base}/storage/${storage}/upload`,
        undefined,
        {
          file: this.c.release.localDisk,
          filename,
          sha256: this.c.release.sha256,
        },
      ),
    );
    return `${storage}:import/${filename}`;
  }
  async install(): Promise<Record<string, unknown>> {
    await this.network();
    await verifyDisk(this.c.release);
    let existing = await this.current();
    if (!existing) {
      const staged = await this.stage();
      await this.network();
      if (await this.current()) {
        throw new Error("VMID appeared during staging; no adoption");
      }
      await this.api.task(
        await this.api.request("POST", `${this.base}/qemu`, {
          vmid: this.c.vmid,
          ...this.desired(),
          virtio0: `${this.c.diskStorage}:0,import-from=${staged}`,
        }),
      );
      // The initial request carries owner/release/config, not a later tag write.
      // Inspect exact imported size before expansion; partial states stop on rerun.
      const cfg = await this.current(this.c.release.virtualSizeGiB);
      if (!cfg) throw new Error("Imported VM missing");
      if (
        cfg.description !== this.marker ||
        !new RegExp(
          `^${this.c.diskStorage}:(?:${this.c.vmid}/)?vm-${this.c.vmid}-disk-[0-9]+(?:\\.(?:raw|qcow2))?(?:,|$)`,
        ).test(String(cfg.virtio0)) ||
        !String(cfg.virtio0).includes(`size=${this.c.release.virtualSizeGiB}G`)
      ) throw new Error("Imported disk/owner mismatch; state retained");
      await this.network();
      const fresh = await this.current(this.c.release.virtualSizeGiB);
      if (
        !/^[0-9a-f]{40}$/.test(cfg.digest ?? "") ||
        digest(fresh) !== digest(cfg)
      ) {
        throw new Error("VM changed before expansion");
      }
      await this.api.task(
        await this.api.request(
          "PUT",
          `${this.base}/qemu/${this.c.vmid}/resize`,
          { disk: "virtio0", size: `${this.c.osDiskGiB}G`, digest: cfg.digest },
        ),
      );
      existing = await this.current();
      if (!existing) throw new Error("Created VM missing");
    }
    await this.guard();
    const status = await this.api.request(
      "GET",
      `${this.base}/qemu/${this.c.vmid}/status/current`,
    );
    if (status.status === "stopped") {
      await this.guard();
      await this.api.task(
        await this.api.request(
          "POST",
          `${this.base}/qemu/${this.c.vmid}/status/start`,
        ),
      );
    } else if (status.status !== "running") {
      throw new Error("VM state uncertain");
    }
    let ready = false;
    for (let i = 0; i < 60; i++) {
      try {
        await this.guard();
        await this.api.request(
          "POST",
          `${this.base}/qemu/${this.c.vmid}/agent/ping`,
        );
        ready = true;
        break;
      } catch {
        await this.sleep(2000);
      }
    }
    if (!ready) {
      throw new Error("Guest agent readiness timeout; state retained");
    }
    await this.guard();
    const check = await this.guest("inspect");
    this.readiness(check);
    await this.guard();
    const installed = await this.guest("install", this.c.publicKey);
    this.readiness(installed);
    const keyFingerprint = "SHA256:" +
      createHash("sha256").update(
        Buffer.from(this.c.publicKey.split(" ")[1], "base64"),
      ).digest("base64").replace(/=+$/, "");
    const hostFingerprint = typeof installed.hostKey === "string" &&
        installed.hostKey.startsWith("ssh-ed25519 ")
      ? "SHA256:" +
        createHash("sha256").update(
          Buffer.from(installed.hostKey.split(" ")[1], "base64"),
        ).digest("base64").replace(/=+$/, "")
      : "invalid";
    if (
      installed.hostFingerprint !== hostFingerprint ||
      installed.keyFingerprint !== keyFingerprint ||
      !/^ssh-ed25519 [A-Za-z0-9+/]+=*$/.test(installed.hostKey) ||
      !/^SHA256:[A-Za-z0-9+/]+$/.test(installed.hostFingerprint)
    ) throw new Error("Guest key readback/trust mismatch");
    return {
      vmid: this.c.vmid,
      owner: this.c.owner,
      release: this.c.release.sha256,
      configuration: this.marker,
      networkRevision: this.c.network.revision,
      osDiskGiB: this.c.osDiskGiB,
      imageVirtualSizeGiB: this.c.release.virtualSizeGiB,
      keyFingerprint,
      hostKey: installed.hostKey,
      hostFingerprint: installed.hostFingerprint,
      targetAcceptance: "pending packet/SSH/root-growth/A-to-B proof",
    };
  }
  readiness(v: any): void {
    if (
      v.contract !== this.c.release.bootstrapContract ||
      v.updateFlake !== this.c.release.updateFlake ||
      v.interface !== "management0" || v.upgradeOperation !== "boot" ||
      v.automaticReboot !== false || v.timerEnabled !== false
    ) throw new Error("Guest bootstrap readiness mismatch; no key injection");
  }
  async guest(action: "inspect" | "install", key?: string): Promise<any> {
    // Only the packaged fixed-purpose helper; no caller command/shell inputs.
    const task = await this.api.request(
      "POST",
      `${this.base}/qemu/${this.c.vmid}/agent/exec`,
      {
        command: [
          "/run/current-system/sw/bin/fireactions-commission",
          action,
          ...(key ? [key] : []),
        ],
      },
    );
    if (!Number.isInteger(task.pid)) {
      throw new Error("Invalid guest process identity");
    }
    for (let i = 0; i < 30; i++) {
      const s = await this.api.request(
        "GET",
        `${this.base}/qemu/${this.c.vmid}/agent/exec-status?pid=${task.pid}`,
      );
      if (s.exited) {
        if (s.exitcode !== 0 || s.signal || s["out-truncated"]) {
          throw new Error("Guest readiness/key operation failed");
        }
        try {
          return JSON.parse(s["out-data"]);
        } catch {
          throw new Error("Invalid guest readiness response");
        }
      }
      await this.sleep(1000);
    }
    throw new Error("Guest operation timeout; no reboot or cleanup");
  }
}
interface Context {
  globalArgs: unknown;
  writeResource: (
    spec: string,
    name: string,
    data: unknown,
  ) => Promise<unknown>;
}
export const behavior = {
  type: "@mickmister/fireactions/appliance",
  version: "2026.12.12.2",
  globalArguments: Config,
  resources: {
    appliance: {
      description: "Sanitized commissioning record, not target acceptance",
      schema: z.strictObject({
        vmid: z.number().int(),
        owner: z.string().uuid(),
        release: z.string(),
        configuration: z.string(),
        networkRevision: z.string(),
        osDiskGiB: z.number(),
        imageVirtualSizeGiB: z.number(),
        keyFingerprint: z.string(),
        hostKey: z.string(),
        hostFingerprint: z.string(),
        targetAcceptance: z.string(),
      }),
      lifetime: "infinite",
      garbageCollection: 10,
    },
  },
  methods: {
    inspect: {
      description:
        "Validate trusted connection, exact release and revision-bound external SDN approval before writes",
      arguments: z.strictObject({}),
      execute: async (_args: Record<string, never>, ctx: Context) => {
        const c = settings(ctx.globalArgs);
        const i = new Installer(c, new Api(c.connection));
        await i.network();
        await verifyDisk(c.release);
        await i.current();
        return { dataHandles: [] };
      },
    },
    install: {
      description:
        "Checksum upload, exact VMID creation/resume, bounded start and fixed-purpose guest commissioning; no cleanup/reboot",
      arguments: z.strictObject({}),
      execute: async (_args: Record<string, never>, ctx: Context) => {
        const c = settings(ctx.globalArgs);
        const result = await new Installer(c, new Api(c.connection)).install();
        return {
          dataHandles: [
            await ctx.writeResource(
              "appliance",
              "commissioned-appliance",
              result,
            ),
          ],
        };
      },
    },
  },
};
