// deno-lint-ignore-file no-explicit-any
/** Existing isolated SDN appliance installer. No managed-network or arbitrary guest command API.
 * API JSON is checked at use sites; unknown fields are not persisted. */
import { z } from "npm:zod@4.1.12";
import { createHash } from "node:crypto";
import { createReadStream } from "node:fs";
import { Api, Connection, validateConnection } from "./transport.ts";
import { ManagedBinding, ManagedNetwork } from "./managed-network.ts";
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
  managedNetwork: ManagedBinding.optional(),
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
const ReceiptIdentity = z.strictObject({
  version: z.literal(1),
  node: id,
  vmid: z.number().int(),
  owner: z.string().uuid(),
  release: z.string().regex(/^[0-9a-f]{64}$/),
  plan: z.string(),
});
export const CreationReceipt = z.discriminatedUnion("phase", [
  ReceiptIdentity.extend({ phase: z.literal("creating") }),
  ReceiptIdentity.extend({
    phase: z.literal("bound"),
    createTask: z.string().regex(/^UPID:[A-Za-z0-9:_-]+$/),
    root: z.string().regex(/^[A-Za-z][A-Za-z0-9_-]*:[A-Za-z0-9/_.-]+$/),
    mac: z.string().regex(/^(?:[A-F0-9]{2}:){5}[A-F0-9]{2}$/),
  }),
]);
export interface ReceiptStore {
  read(): Promise<unknown>;
  write(value: z.infer<typeof CreationReceipt>): Promise<unknown>;
}
// Deliberately no in-memory fallback: production and reruns must use durable resources.
const unavailableStore: ReceiptStore = {
  read: () => Promise.resolve(null),
  write: () =>
    Promise.reject(new Error("Durable creation receipt unavailable")),
};
function object(v: any): v is Record<string, any> {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}
// PVE property strings are key-addressed, not order-addressed. No duplicate/empty flags.
function properties(value: unknown, primary: string): Record<string, string> {
  if (typeof value !== "string") throw new Error("Invalid VM property string");
  const result: Record<string, string> = Object.create(null);
  for (const [i, part] of value.split(",").entries()) {
    const at = part.indexOf("=");
    const key = at < 0 && i === 0 ? primary : part.slice(0, at);
    const val = at < 0 && i === 0 ? part : part.slice(at + 1);
    if (!key || !val || (at < 0 && i !== 0) || Object.hasOwn(result, key)) {
      throw new Error("Duplicate or malformed VM property");
    }
    result[key] = val;
  }
  return result;
}
// Explicit PVE 9 API defaults, not permission to add arbitrary configuration.
const defaults: Record<string, string> = {
  acpi: "1",
  "allow-ksm": "1",
  autostart: "0",
  cpulimit: "0",
  hotplug: "network,disk,usb",
  keephugepages: "0",
  kvm: "1",
  numa: "0",
  migrate_downtime: "0.1",
  migrate_speed: "0",
  protection: "0",
  reboot: "1",
  scsihw: "lsi",
  shares: "1000",
  tablet: "1",
  tdf: "0",
  template: "0",
  vcpus: "0",
};
export function validDhcpRanges(subnet: any): boolean {
  const ipv4 = (s: unknown): number | null => {
    if (
      typeof s !== "string" ||
      !/^(0|[1-9]\d{0,2})(\.(0|[1-9]\d{0,2})){3}$/.test(s)
    ) return null;
    const parts = s.split(".").map(Number);
    return parts.some((n) => n > 255)
      ? null
      : parts.reduce((a, b) => a * 256 + b, 0);
  };
  // Require the real API CIDR, not a synthetic request string. Snapshot hashes
  // retain the actual parsed objects and therefore require renewed approval.
  if (typeof subnet.cidr !== "string") return false;
  const [network, prefix, extra] = subnet.cidr.split("/");
  const lo = ipv4(network), bits = Number(prefix);
  if (extra || lo === null || !/^(\d|[12]\d|3[0-2])$/.test(prefix)) {
    return false;
  }
  const size = 2 ** (32 - bits), hi = lo + size - 1;
  if (lo % size) return false;
  let last = lo;
  return Array.isArray(subnet["dhcp-range"]) &&
    subnet["dhcp-range"].length > 0 &&
    subnet["dhcp-range"].every((r: any) => {
      if (
        !object(r) ||
        Object.keys(r).sort().join(",") !== "end-address,start-address"
      ) return false;
      const start = ipv4(r["start-address"]), end = ipv4(r["end-address"]);
      if (
        start === null || end === null || start <= last || start > end ||
        end >= hi
      ) return false;
      const gateway = ipv4(subnet.gateway);
      if (gateway === null || (start <= gateway && gateway <= end)) {
        return false;
      }
      last = end;
      return true;
    });
}
export class Installer {
  readonly c: Settings;
  readonly base: string;
  readonly marker: string;
  constructor(
    input: unknown,
    readonly api: Remote,
    private sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms)),
    private receipts: ReceiptStore = unavailableStore,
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
    if (this.c.managedNetwork) {
      const b = this.c.managedNetwork, p = b.plan;
      if (
        p.owner !== this.c.owner || p.node !== this.c.connection.node ||
        p.zone !== n.zone || p.vnet !== n.vnet || p.gateway !== n.gateway ||
        p.operatorCidr !== n.operatorCidr
      ) throw new Error("Managed network installer binding mismatch");
      await new ManagedNetwork(p, this.api, {
        read: () => Promise.resolve(b.receipt),
        write: () => Promise.reject(new Error("Read-only binding")),
      }).inspect();
      // VNet maps can drop later at host INPUT/OUTPUT, but routed host FORWARD
      // does not traverse that map. Strict routed IPv6/DHCP paths remain unresolved.
      throw new Error(
        "Managed commissioning blocked: strict routed IPv6/DHCP and attachment enforcement contract unresolved; no VM staging/start permitted",
      );
    }
    const [
      v,
      zone,
      subnet,
      nodeZones,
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
      this.api.request("GET", `/cluster/sdn/vnets/${n.vnet}/firewall/rules`),
      this.api.request("GET", `/cluster/sdn/vnets/${n.vnet}/firewall/options`),
    ]);
    // A managed VNet may not downgrade into existing mode by omitting the
    // optional receipt binding. The ownership marker is deliberately API-visible.
    if (
      typeof v?.alias === "string" && v.alias.startsWith("fireactions-managed:")
    ) {
      throw new Error(
        "Managed network requires binding; commissioning blocked",
      );
    }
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
      !validDhcpRanges(subnet) || !Array.isArray(pending) ||
      pending.length !== 0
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
    // Exact-path effective results include inherited grants. Values are propagation,
    // NOT grant booleans: zero is a valid grant on this exact path.
    const requirements: Array<[string, string[][]]> = [
      [
        `/vms/${this.c.vmid}`,
        [
          "VM.Allocate",
          "VM.Audit",
          "VM.Config.Disk",
          "VM.Config.Network",
          "VM.Config.Options",
          "VM.Config.CPU",
          "VM.Config.Memory",
          "VM.PowerMgmt",
          "VM.GuestAgent.Unrestricted",
        ].map((p) => [p]),
      ],
      [`/sdn/zones/${n.zone}`, [["SDN.Allocate"], ["SDN.Audit"]]],
      [`/sdn/zones/${n.zone}/${n.vnet}`, [["SDN.Use"], [
        "SDN.Audit",
        "SDN.Allocate",
      ]]],
      [`/storage/${this.c.diskStorage}`, [["Datastore.AllocateSpace"]]],
      [`/storage/${this.c.importStorage}`, [["Datastore.AllocateTemplate"], [
        "Datastore.Allocate",
      ], [
        "Datastore.Audit",
        "Datastore.AllocateSpace",
      ]]],
    ];
    for (const [path, groups] of requirements) {
      const response = await this.api.request(
        "GET",
        `/access/permissions?path=${encodeURIComponent(path)}`,
      );
      if (
        !object(response) ||
        Object.entries(response).some(([k, grants]) =>
          !k.startsWith("/") || !object(grants) ||
          Object.values(grants).some((v) =>
            v !== 0 && v !== 1 && v !== false && v !== true
          )
        )
      ) {
        throw new Error("Malformed effective ACL response");
      }
      const grants = response[path];
      if (
        !object(grants) ||
        !groups.every((g) => g.some((p) => Object.hasOwn(grants, p)))
      ) {
        throw new Error("Required effective ACLs missing");
      }
    }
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
      sockets: 1,
      numa: 0,
      memory: c.memoryMiB,
      balloon: 0,
      agent: "1",
      onboot: 0,
      net0: `virtio,bridge=${c.network.vnet},firewall=1`,
      boot: "order=virtio0",
      ostype: "l26",
    };
  }
  private receiptIdentity() {
    return {
      version: 1 as const,
      node: this.c.connection.node,
      vmid: this.c.vmid,
      owner: this.c.owner,
      release: this.c.release.sha256,
      plan: this.marker,
    };
  }
  private async receipt() {
    const raw = await this.receipts.read();
    if (raw === null) return null;
    const parsed = CreationReceipt.safeParse(raw);
    if (!parsed.success) {
      throw new Error(
        "Malformed creation receipt; manual reconciliation required",
      );
    }
    const { phase: _phase, ...identity } = parsed.data;
    for (const [k, v] of Object.entries(this.receiptIdentity())) {
      if ((identity as any)[k] !== v) {
        throw new Error(
          "Creation receipt mismatch; manual reconciliation required",
        );
      }
    }
    if (parsed.data.phase !== "bound") {
      throw new Error("Incomplete creation; manual reconciliation required");
    }
    return parsed.data;
  }
  async current(expectedGiB = this.c.osDiskGiB): Promise<any | undefined> {
    const receipt = await this.receipt();
    const cfg = await this.inspectConfig(expectedGiB);
    if (!cfg && receipt) {
      throw new Error("Recorded VM missing; manual reconciliation required");
    }
    if (cfg) {
      if (!receipt) {
        throw new Error("No creation receipt; manual reconciliation required");
      }
      if (
        properties(cfg.virtio0, "file").file !== receipt.root ||
        properties(cfg.net0, "virtio").virtio.toUpperCase() !== receipt.mac
      ) {
        throw new Error("Created volume/NIC identity mismatch");
      }
    }
    return cfg;
  }
  // Only install's successful create path can inspect an unbound VM. Never a resume bypass.
  private async inspectConfig(expectedGiB: number): Promise<any | undefined> {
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
    if (!object(config)) throw new Error("Malformed VM config");
    for (const [k, v] of Object.entries(this.desired())) {
      if (k === "net0") {
        const net = properties(config[k], "virtio");
        if (
          !/^(?:[A-Fa-f0-9]{2}:){5}[A-Fa-f0-9]{2}$/.test(net.virtio) ||
          net.bridge !== this.c.network.vnet || net.firewall !== "1" ||
          Object.keys(net).some((key) =>
            !["virtio", "bridge", "firewall"].includes(key)
          )
        ) {
          throw new Error("Owned VM network mismatch");
        }
      } else if (String(config[k]) !== String(v)) {
        throw new Error("VM ownership/configuration mismatch; no writes");
      }
    }
    for (const [key, value] of Object.entries(config)) {
      if (Object.hasOwn(this.desired(), key) || key === "virtio0") continue;
      if (Object.hasOwn(defaults, key) && String(value) === defaults[key]) {
        continue;
      }
      if (key === "digest" && /^[0-9a-f]{40}$/.test(String(value))) continue;
      if (
        key === "meta" &&
        /^creation-qemu=\d+(?:\.\d+){1,2},ctime=\d+$/.test(String(value))
      ) continue;
      if (key === "vmgenid" && z.string().uuid().safeParse(value).success) {
        continue;
      }
      if (key === "smbios1" && /^uuid=[0-9a-f-]{36}$/i.test(String(value))) {
        continue;
      }
      if (key === "cpuunits" && ["100", "1024"].includes(String(value))) {
        continue;
      }
      throw new Error(
        "Unexpected/partial VM resources or unsupported defaults",
      );
    }
    const disk = properties(config.virtio0, "file");
    if (
      !new RegExp(
        `^${this.c.diskStorage}:(?:${this.c.vmid}/)?vm-${this.c.vmid}-disk-[0-9]+(?:\\.(?:raw|qcow2))?$`,
      ).test(disk.file) || disk.size !== `${expectedGiB}G` ||
      Object.keys(disk).some((key) => !["file", "size"].includes(key))
    ) {
      throw new Error(
        "Partial or mismatched OS disk; retained without cleanup",
      );
    }
    const volumes = await this.api.request(
      "GET",
      `${this.base}/storage/${this.c.diskStorage}/content?vmid=${this.c.vmid}`,
    );
    const volid = disk.file;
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
    await this.network();
    if (await this.current()) throw new Error("VMID appeared before upload");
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
      // Durable intent prevents silent retry after uncertain POST/task/process failure.
      const intent = { ...this.receiptIdentity(), phase: "creating" as const };
      await this.receipts.write(intent);
      if (digest(await this.receipts.read()) !== digest(intent)) {
        throw new Error("Creation intent persistence failed; no create");
      }
      await this.network();
      const beforeCreate = await this.api.request(
        "GET",
        "/cluster/resources?type=vm",
      );
      if (
        !Array.isArray(beforeCreate) ||
        beforeCreate.some((v: any) => Number(v.vmid) === this.c.vmid)
      ) {
        throw new Error(
          "VMID appeared before creation; manual reconciliation required",
        );
      }
      // Exclusive commissioning is mandatory: PVE has no atomic create+volume receipt API.
      const createTask = await this.api.request("POST", `${this.base}/qemu`, {
        vmid: this.c.vmid,
        ...this.desired(),
        virtio0: `${this.c.diskStorage}:0,import-from=${staged}`,
      });
      await this.api.task(createTask);
      const cfg = structuredClone(
        await this.inspectConfig(this.c.release.virtualSizeGiB),
      );
      if (!cfg) {
        throw new Error("Imported VM missing; manual reconciliation required");
      }
      const bound = CreationReceipt.parse({
        ...this.receiptIdentity(),
        phase: "bound",
        createTask,
        root: properties(cfg.virtio0, "file").file,
        mac: properties(cfg.net0, "virtio").virtio.toUpperCase(),
      });
      // Separate readback must match BEFORE persisting: never bind one observation
      // and resize/start another. Still not safe against concurrent privileged actors.
      if (
        digest(await this.inspectConfig(this.c.release.virtualSizeGiB)) !==
          digest(cfg)
      ) {
        throw new Error("VM changed during creation binding; state retained");
      }
      await this.receipts.write(bound);
      if (digest(await this.receipts.read()) !== digest(bound)) {
        throw new Error("Creation receipt persistence failed; state retained");
      }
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
      await this.guard();
      try {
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
    await this.guard();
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
  readResource: (name: string) => Promise<Record<string, unknown> | null>;
  writeResource: (
    spec: string,
    name: string,
    data: unknown,
  ) => Promise<unknown>;
}
function receiptStore(ctx: Context): ReceiptStore {
  return {
    read: () => ctx.readResource("creation-receipt"),
    write: (value) => ctx.writeResource("creation", "creation-receipt", value),
  };
}
export const behavior = {
  type: "@mickmister/fireactions/appliance",
  version: "2026.12.12.3",
  globalArguments: Config,
  resources: {
    creation: {
      description:
        "Durable creation intent and exact imported-volume binding; manual recovery only",
      schema: CreationReceipt,
      lifetime: "infinite",
      garbageCollection: 1,
    },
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
        const i = new Installer(
          c,
          new Api(c.connection),
          undefined,
          receiptStore(ctx),
        );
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
        const result = await new Installer(
          c,
          new Api(c.connection),
          undefined,
          receiptStore(ctx),
        ).install();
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
