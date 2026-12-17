// deno-lint-ignore-file no-explicit-any
/** MIT licensed staged SDN protocol. Public mutation is disabled; never a REST proxy. */
import { z } from "npm:zod@4.1.12";
import { createHash } from "node:crypto";
import { Api, Connection, validateConnection } from "./transport.ts";
import type { Remote } from "./appliance.ts";
export function hash(v: unknown): string {
  const sort = (x: any): any =>
    Array.isArray(x)
      ? x.map(sort)
      : x && typeof x === "object"
      ? Object.fromEntries(Object.keys(x).sort().map((k) => [k, sort(x[k])]))
      : x;
  return createHash("sha256").update(JSON.stringify(sort(v))).digest("hex");
}
const name = z.string().regex(/^[A-Za-z][A-Za-z0-9]{1,7}$/);
const sha = z.string().regex(/^[a-f0-9]{64}$/);
export const Plan = z.strictObject({
  owner: z.string().uuid(),
  node: name,
  zone: name,
  vnet: name,
  subnet: z.cidrv4(),
  gateway: z.ipv4(),
  dhcpStart: z.ipv4(),
  dhcpEnd: z.ipv4(),
  operatorCidr: z.cidrv4(),
  managementCidrs: z.array(z.cidrv4()).min(1),
  // No route mutation: explicit source-restricted site router prerequisite.
  route: z.strictObject({
    reference: z.string().min(1),
    source: z.cidrv4(),
    destination: z.cidrv4(),
    approvedBy: z.string().min(1),
  }),
  dns: z.ipv4(),
  updateAddresses: z.array(z.ipv4()).min(1).max(128),
  services: z.strictObject({
    reference: z.string().min(1),
    approvedBy: z.string().min(1),
    dnsmasqReady: z.literal(true),
  }),
  // Operator supplies an independently reviewed exact installed build binding.
  // No released package minimum is inferred from an upstream master revision.
  compatibility: z.strictObject({
    review: z.string().min(1),
    pveVersion: z.string().regex(/^9\.[0-9]+(?:\.[0-9]+)?$/),
    dnsmasq: z.string().min(1),
    network: z.string().min(1),
    firewall: z.string().min(1),
    networkSource: z.literal("85b2918990327e92d1ced1933e04c595b2de4800"),
    firewallSource: z.literal("2afc3160e853f92e369b58bc4af668ab4c9cdb5c"),
  }),
  exclusiveCommissioning: z.literal(true),
});
export type NetworkPlan = z.infer<typeof Plan>;
function ip(s: string): number {
  return s.split(".").reduce((a, b) => a * 256 + Number(b), 0);
}
function range(s: string): [number, number] {
  const [a, p] = s.split("/"), size = 2 ** (32 - Number(p));
  const low = Math.floor(ip(a) / size) * size;
  if (low !== ip(a)) throw new Error("Noncanonical CIDR");
  return [low, low + size - 1];
}
function overlaps(a: string, b: string): boolean {
  const [l, h] = range(a), [j, k] = range(b);
  return l <= k && j <= h;
}
const privateRanges = [
  "0.0.0.0/8",
  "10.0.0.0/8",
  "100.64.0.0/10",
  "127.0.0.0/8",
  "169.254.0.0/16",
  "172.16.0.0/12",
  "192.168.0.0/16",
  "192.0.0.0/24",
  "192.0.2.0/24",
  "198.18.0.0/15",
  "198.51.100.0/24",
  "203.0.113.0/24",
  "224.0.0.0/3",
];
export function plan(input: unknown): NetworkPlan {
  let p: NetworkPlan;
  try {
    p = Plan.parse(input);
  } catch {
    throw new Error("Invalid managed-network plan (values suppressed)");
  }
  const [lo, hi] = range(p.subnet);
  if (
    !(["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"].some((r) => {
      const [a, b] = range(r);
      return lo >= a && hi <= b;
    })) || hi - lo < 7 || hi - lo > 65535
  ) throw new Error("Unsupported isolated subnet");
  const [start, end, gw] = [p.dhcpStart, p.dhcpEnd, p.gateway].map(ip);
  if (
    start <= lo || end >= hi || start !== end || gw <= lo || gw >= hi ||
    (gw >= start && gw <= end)
  ) throw new Error("Invalid DHCP/gateway range");
  range(p.operatorCidr);
  if (
    Number(p.operatorCidr.split("/")[1]) < 24 ||
    overlaps(p.subnet, p.operatorCidr) ||
    p.managementCidrs.some((r) => overlaps(p.subnet, r))
  ) throw new Error("Overlapping network or unbounded operator source");
  if (p.route.source !== p.operatorCidr || p.route.destination !== p.subnet) {
    throw new Error("Route/source contradiction");
  }
  const destinations = [p.dns, ...p.updateAddresses];
  if (
    new Set(p.updateAddresses).size !== p.updateAddresses.length ||
    destinations.some((a) =>
      [...privateRanges, ...p.managementCidrs, p.operatorCidr, p.subnet].some((
        r,
      ) => overlaps(a + "/32", r))
    )
  ) throw new Error("Private/host/metadata or contradictory egress");
  return p;
}
export const NetworkReceipt = z.strictObject({
  version: z.literal(1),
  owner: z.string().uuid(),
  plan: Plan,
  phase: z.enum(["intent", "complete"]),
  active: sha.optional(),
});
export interface Store {
  read(): Promise<unknown>;
  write(v: any): Promise<unknown>;
}
export const unavailable: Store = {
  read: () => Promise.resolve(null),
  write: () => Promise.reject(new Error("Durable receipt unavailable")),
};
function obj(v: any): boolean {
  return !!v && typeof v === "object" && !Array.isArray(v);
}
function array(v: any): any[] {
  if (!Array.isArray(v) || v.some((x) => !obj(x))) {
    throw new Error("Malformed API collection");
  }
  return v;
}
// Empty rule-list digest is SHA1 of zero bytes, per copy_list_with_digest at
// pve-firewall 2afc3160e853f92e369b58bc4af668ab4c9cdb5c, not the options digest.
export const EMPTY_RULE_DIGEST = "da39a3ee5e6b4b0d3255bfef95601890afd80709";
function apiDigest(v: any): string {
  if (!obj(v) || !/^[a-f0-9]{40}$/.test(v.digest)) {
    throw new Error("Missing/invalid firewall CAS digest");
  }
  return v.digest;
}
function ruleDigest(rows: any[]): string {
  if (!rows.length) return EMPTY_RULE_DIGEST;
  const digest = apiDigest(rows[0]);
  if (rows.some((r) => apiDigest(r) !== digest)) {
    throw new Error("Inconsistent rule digest");
  }
  return digest;
}
function clean(v: any): any {
  if (!obj(v)) throw new Error("Malformed API object");
  const { digest: _digest, ...rest } = v;
  return rest;
}
function merged(actual: any, pending: any, subnet: boolean) {
  if (pending !== undefined && (!obj(pending))) {
    throw new Error("Malformed pending overlay");
  }
  const value = { ...actual, ...(pending ?? {}) };
  if (subnet && Array.isArray(value["dhcp-range"])) {
    value["dhcp-range"] = value["dhcp-range"].map((r: any) => {
      if (typeof r !== "string") return r;
      const match = /^start-address=([0-9.]+),end-address=([0-9.]+)$/.exec(r);
      if (!match) throw new Error("Unknown DHCP range encoding");
      return { "start-address": match[1], "end-address": match[2] };
    });
  }
  return value;
}
function exact(
  v: any,
  desired: any,
  optional: Record<string, unknown> = {},
): void {
  const got = clean(v);
  for (const [k, value] of Object.entries(optional)) {
    if (got[k] === value || got[k] === Number(value)) delete got[k];
  }
  // PVE booleans may be JSON boolean or integer. No other unknown defaults accepted.
  for (const k of Object.keys(got)) {
    if (typeof got[k] === "boolean") got[k] = Number(got[k]);
  }
  if (hash(got) !== hash(desired)) {
    throw new Error(
      "Configuration drift/unsupported fields; manual reconciliation required",
    );
  }
}
export const NAMESPACE_BLOCKED =
  "Managed-network provision DISABLED: allowed APIs do not establish complete pre-mutation interface/dummy/OVS namespace preservation";
export const networkStatus = {
  provision: "disabled",
  namespace: "unresolved",
  packetIsolation: "blocked",
  task19_1: "BLOCKED",
} as const;

/** Normalize main-interface IPv4 metadata, never infer completeness from it. */
export function connectedPrefixes(row: any): string[] {
  const present = (k: string) => Object.hasOwn(row, k) && row[k] !== "";
  if (!["address", "netmask", "cidr"].some(present)) return [];
  let address: string | undefined, bits: number | undefined;
  const prefix = (value: unknown): number => {
    if (typeof value !== "string") throw new Error("Malformed netmask");
    if (/^(?:[0-9]|[12][0-9]|3[0-2])$/.test(value)) return Number(value);
    if (!z.ipv4().safeParse(value).success) {
      throw new Error("Malformed netmask");
    }
    const binary = ip(value).toString(2).padStart(32, "0");
    if (!/^1*0*$/.test(binary)) throw new Error("Noncontiguous netmask");
    return binary.indexOf("0") < 0 ? 32 : binary.indexOf("0");
  };
  if (present("cidr")) {
    if (
      typeof row.cidr !== "string" || !z.cidrv4().safeParse(row.cidr).success
    ) {
      throw new Error("Malformed connected CIDR");
    }
    const [a, p] = row.cidr.split("/");
    address = a;
    bits = prefix(p);
  }
  if (present("address")) {
    if (
      !z.ipv4().safeParse(row.address).success ||
      (address && address !== row.address)
    ) {
      throw new Error("Contradictory/ambiguous address metadata");
    }
    address = row.address;
  }
  if (present("netmask")) {
    const p = prefix(row.netmask);
    if (bits !== undefined && bits !== p) {
      throw new Error("Contradictory netmask");
    }
    bits = p;
  }
  if (!address || bits === undefined) {
    throw new Error("Incomplete connected prefix");
  }
  const size = 2 ** (32 - bits), low = Math.floor(ip(address) / size) * size;
  return [
    [24, 16, 8, 0].map((shift) => Math.floor(low / 2 ** shift) % 256).join(
      ".",
    ) + "/" + bits,
  ];
}
function checkNet(value: unknown, kind: string, forbidden: string): void {
  if (typeof value !== "string" || !value.length) {
    throw new Error("Malformed net property string");
  }
  const keys = new Set<string>();
  const models = [
    "virtio",
    "e1000",
    "e1000e",
    "rtl8139",
    "vmxnet3",
    "ne2k_pci",
    "i82551",
    "i82557b",
    "i82559er",
  ];
  const allowed = kind === "qemu"
    ? [
      ...models,
      "bridge",
      "firewall",
      "link_down",
      "macaddr",
      "mtu",
      "queues",
      "rate",
      "tag",
      "trunks",
    ]
    : [
      "name",
      "bridge",
      "firewall",
      "hwaddr",
      "ip",
      "ip6",
      "gw",
      "gw6",
      "mtu",
      "rate",
      "tag",
      "trunks",
      "type",
      "link_down",
    ];
  for (const part of value.split(",")) {
    const match = /^([a-zA-Z][a-zA-Z0-9_-]*)=([^=,\s]+)$/.exec(part);
    if (!match || keys.has(match[1])) {
      throw new Error("Malformed/duplicate net property");
    }
    const [, key, v] = match;
    keys.add(key);
    if (!allowed.includes(key)) throw new Error("Unsupported net property");
    if (
      key === "bridge" && (!/^[a-zA-Z0-9_.:-]+$/.test(v) || v === forbidden)
    ) {
      throw new Error("Foreign/ambiguous VM/CT attachment");
    }
  }
  if (
    kind === "lxc"
      ? !keys.has("name")
      : models.filter((k) => keys.has(k)).length !== 1
  ) {
    throw new Error("Ambiguous net device identity");
  }
}
export class ManagedNetwork {
  readonly p: NetworkPlan;
  readonly base: string;
  constructor(
    input: unknown,
    readonly api: Remote,
    readonly store: Store = unavailable,
  ) {
    this.p = plan(input);
    this.base = `/nodes/${this.p.node}`;
  }
  desired() {
    const p = this.p;
    return {
      zone: {
        zone: p.zone,
        type: "simple",
        nodes: p.node,
        dhcp: "dnsmasq",
        ipam: "pve",
      },
      vnet: {
        vnet: p.vnet,
        type: "vnet",
        zone: p.zone,
        "isolate-ports": 1,
        // Supply and bind the MAC rather than accepting SimplePlugin's random default.
        mac: this.mac(),
        alias: `fireactions-managed:${p.owner}`,
      },
      subnetOverlay: {
        gateway: p.gateway,
        snat: 1,
        "dhcp-dns-server": p.dns,
        "dhcp-range": [`start-address=${p.dhcpStart},end-address=${p.dhcpEnd}`],
      },
      subnet: {
        subnet: p.subnet,
        type: "subnet",
        vnet: p.vnet,
        gateway: p.gateway,
        snat: 1,
        "dhcp-dns-server": p.dns,
        "dhcp-range": [`start-address=${p.dhcpStart},end-address=${p.dhcpEnd}`],
      },
    };
  }
  mac(): string {
    return "02:" + hash(this.p.owner).slice(0, 10).match(/../g)!.join(":");
  }
  async prerequisites(): Promise<void> {
    const p = this.p, api = this.api;
    const version = await api.request("GET", "/version");
    if (!obj(version) || version.version !== p.compatibility.pveVersion) {
      throw new Error("PVE 9 with documented SDN lock API required");
    }
    const nodes = array(await api.request("GET", "/nodes"));
    if (
      nodes.length !== 1 || nodes[0].node !== p.node ||
      nodes[0].status !== "online"
    ) throw new Error("Only an online single-node installation is supported");
    for (
      const [path, privileges] of [
        ["/sdn", ["SDN.Audit", "SDN.Allocate"]],
        [
          "/sdn/zones",
          ["SDN.Audit", "SDN.Allocate"],
        ],
        [`/nodes/${p.node}`, ["Sys.Audit"]],
        ["/vms", ["VM.Audit"]],
      ] as Array<[string, string[]]>
    ) {
      const acl = await api.request(
        "GET",
        `/access/permissions?path=${encodeURIComponent(path)}`,
      );
      if (
        !obj(acl) || !obj(acl[path]) ||
        // Root non-propagating Audit cannot prove unfiltered descendant listings.
        (["/sdn", "/vms"].includes(path) &&
          ![1, true].includes(
            acl[path][path === "/sdn" ? "SDN.Audit" : "VM.Audit"],
          )) ||
        Object.values(acl).some((g: any) =>
          !obj(g) ||
          Object.values(g).some((v) => ![0, 1, false, true].includes(v as any))
        ) || !privileges.every((x) => Object.hasOwn(acl[path], x))
      ) throw new Error("Exact-path effective ACLs required");
    }
    const packages = array(
      await api.request("GET", `${this.base}/apt/versions`),
    );
    const expectedPackages: Record<string, string> = {
      dnsmasq: p.compatibility.dnsmasq,
      "libpve-network-perl": p.compatibility.network,
      "proxmox-firewall": p.compatibility.firewall,
    };
    for (const [pkg, expectedVersion] of Object.entries(expectedPackages)) {
      if (
        !packages.some((x) =>
          x.Package === pkg && x.CurrentState === "Installed" &&
          x.OldVersion === expectedVersion
        )
      ) {
        throw new Error(
          "Required installed SDN/DHCP/firewall package not verified",
        );
      }
    }
    const services = array(await api.request("GET", `${this.base}/services`));
    if (
      !services.some((x) =>
        x.service === "proxmox-firewall" && x.state === "running"
      ) || services.some((x) =>
        x.service === "pve-firewall" && x.state === "running"
      )
    ) throw new Error("Exclusive running nftables firewall backend required");
    const host = await api.request("GET", `${this.base}/firewall/options`),
      cluster = await api.request("GET", "/cluster/firewall/options");
    if (
      !obj(host) || !obj(cluster) || Number(host.nftables) !== 1 ||
      Number(host.enable ?? 1) !== 1 || Number(cluster.enable) !== 1
    ) {
      throw new Error(
        "Existing enabled nftables backend required; no migration",
      );
    }
  }
  async views(): Promise<Record<string, any[]>> {
    // Root SDN lock additionally checks all pending config classes server-side, including future ones.
    const result: Record<string, any[]> = {};
    for (const kind of ["zones", "vnets", "controllers", "ipams", "dns"]) {
      result[kind] = array(
        await this.api.request("GET", `/cluster/sdn/${kind}?pending=1`),
      );
    }
    for (const v of result.vnets) {
      if (
        typeof v.vnet !== "string" || !/^[A-Za-z][A-Za-z0-9]{1,7}$/.test(v.vnet)
      ) throw new Error("Malformed global VNet view");
      result[`subnets/${v.vnet}`] = array(
        await this.api.request(
          "GET",
          `/cluster/sdn/vnets/${v.vnet}/subnets?pending=1`,
        ),
      );
    }
    return result;
  }
  pending(views: Record<string, any[]>, owned = false): void {
    for (const [kind, rows] of Object.entries(views)) {
      for (const row of rows) {
        if (
          (Object.hasOwn(row, "pending") && !obj(row.pending)) ||
          (Object.hasOwn(row, "state") &&
            !["new", "changed", "deleted"].includes(row.state))
        ) throw new Error("Malformed pending state");
        if (row.state || (row.pending && Object.keys(row.pending).length)) {
          const d = this.desired();
          const desired = kind === "zones" && row.zone === this.p.zone
            ? d.zone
            : kind === "vnets" && row.vnet === this.p.vnet
            ? d.vnet
            : kind === `subnets/${this.p.vnet}` &&
                row.subnet === this.subnetId()
            ? d.subnet
            : null;
          if (!owned || !desired || row.state !== "new") {
            throw new Error(
              "Unrelated/ambiguous pending SDN changes; apply refused",
            );
          }
          this.pendingRow(row, kind, desired);
        }
      }
    }
  }
  pendingRow(row: any, kind: string, desired: any) {
    const { state: _state, pending, ...actual } = row;
    if (kind.startsWith("subnets/")) {
      // Newly created pending section has derived identity and [] parsed from the
      // absent top-level range; only its pending overlay contains request strings.
      exact(actual, {
        type: "subnet",
        vnet: this.p.vnet,
        subnet: this.subnetId(),
        ...this.subnetIdentity(),
        "dhcp-range": [],
      });
      exact(pending, this.desired().subnetOverlay);
    } else {
      exact(
        merged(actual, pending, false),
        desired,
        kind === "zones" ? { "dedicated-vrf": 0 } : { vlanaware: 0 },
      );
    }
  }
  subnetIdentity() {
    const [network, mask] = this.p.subnet.split("/");
    return {
      id: this.subnetId(),
      zone: this.p.zone,
      network,
      mask,
      cidr: this.p.subnet,
    };
  }
  private async persist(v: any) {
    await this.store.write(v);
    if (hash(await this.store.read()) !== hash(v)) {
      throw new Error(
        "Receipt persistence failed; retain state and reconcile manually",
      );
    }
  }
  private async receipt() {
    const raw = await this.store.read();
    if (raw === null) return null;
    const r = NetworkReceipt.safeParse(raw);
    if (
      !r.success || r.data.owner !== this.p.owner ||
      hash(r.data.plan) !== hash(this.p) || r.data.phase !== "complete" ||
      !r.data.active
    ) {
      throw new Error(
        "Incomplete/mismatched receipt; retain state and reconcile manually",
      );
    }
    return r.data;
  }
  subnetId() {
    return `${this.p.zone}-${this.p.subnet.replace("/", "-")}`;
  }
  subnetRead() {
    const { subnet: _subnet, ...rest } = this.desired().subnet;
    return {
      ...rest,
      subnet: this.subnetId(),
      ...this.subnetIdentity(),
      "dhcp-range": [{
        "start-address": this.p.dhcpStart,
        "end-address": this.p.dhcpEnd,
      }],
    };
  }
  async active(): Promise<any> {
    const p = this.p, d = this.desired();
    const paths = [
      `/cluster/sdn/zones/${p.zone}`,
      `/cluster/sdn/vnets/${p.vnet}`,
      `/cluster/sdn/vnets/${p.vnet}/subnets/${
        encodeURIComponent(this.subnetId())
      }`,
    ];
    const values = [];
    for (const [i, path] of paths.entries()) {
      const value = await this.api.request("GET", path + "?running=1");
      // Subnet read API returns section ID in subnet, separate CIDR, parsed DHCP objects.
      exact(
        value,
        [d.zone, d.vnet, this.subnetRead()][i],
        i === 0 ? { "dedicated-vrf": 0 } : i === 1 ? { vlanaware: 0 } : {},
      );
      values.push(clean(value));
    }
    const options = await this.api.request(
      "GET",
      `/cluster/sdn/vnets/${p.vnet}/firewall/options`,
    );
    exact(options, { enable: 1, policy_forward: "DROP" });
    const rules = array(
      await this.api.request(
        "GET",
        `/cluster/sdn/vnets/${p.vnet}/firewall/rules`,
      ),
    );
    verifyRules(rules, forwardRules(p));
    const zones = array(
      await this.api.request("GET", `${this.base}/sdn/zones`),
    );
    await this.inventory(true);
    const runtime = await this.runtimeEvidence();
    if (!zones.some((x) => x.zone === p.zone && x.status === "available")) {
      throw new Error("Active zone unavailable");
    }
    return {
      values,
      options: clean(options),
      rules: rules.map(clean),
      interface: runtime,
    };
  }
  // No production implementation: parser/synthetic rows cannot establish this.
  protected runtimeEvidence(): Promise<unknown> {
    return Promise.reject(new Error(NAMESPACE_BLOCKED));
  }
  async inventory(complete = false): Promise<any[]> {
    // Main interfaces parser only; NOT complete physical/kernel namespace proof.
    const rows = array(await this.api.request("GET", `${this.base}/network`));
    const names = new Set<string>();
    for (const row of rows) {
      if (typeof row.iface !== "string" || names.has(row.iface)) {
        throw new Error("Malformed/duplicate interface inventory");
      }
      names.add(row.iface);
      const prefixes = connectedPrefixes(row);
      if (row.iface === this.p.vnet) {
        if (!complete) {
          throw new Error("Preexisting local interface; no takeover");
        }
        // A parser row is not runtime ownership evidence, even if fields match.
      } else if (prefixes.some((r) => overlaps(r, this.p.subnet))) {
        throw new Error("Conflicting connected prefix");
      }
    }
    // Both APIs support current=1; default config applies pending changes.
    // Their pending arrays additionally expose deleted/replaced current values.
    for (const kind of ["qemu", "lxc"]) {
      const ids = new Set<number>();
      for (
        const vm of array(await this.api.request("GET", `${this.base}/${kind}`))
      ) {
        if (!Number.isInteger(vm.vmid) || vm.vmid <= 0 || ids.has(vm.vmid)) {
          throw new Error("Malformed/duplicate VM inventory");
        }
        ids.add(vm.vmid);
        const path = `${this.base}/${kind}/${vm.vmid}`;
        for (const suffix of ["/config?current=1", "/config"]) {
          const config = await this.api.request("GET", path + suffix);
          if (!obj(config)) throw new Error("Malformed attachment inventory");
          for (const [key, value] of Object.entries(config)) {
            if (/^net[0-9]+$/.test(key)) checkNet(value, kind, this.p.vnet);
          }
        }
        const keys = new Set<string>();
        for (
          const row of array(await this.api.request("GET", path + "/pending"))
        ) {
          if (typeof row.key !== "string" || keys.has(row.key)) {
            throw new Error("Malformed/duplicate pending config");
          }
          keys.add(row.key);
          if (/^net[0-9]+$/.test(row.key)) {
            if (
              !Object.hasOwn(row, "value") && !Object.hasOwn(row, "pending")
            ) {
              throw new Error("Missing pending attachment value");
            }
            for (const key of ["value", "pending"]) {
              if (Object.hasOwn(row, key)) {
                checkNet(row[key], kind, this.p.vnet);
              }
            }
          }
        }
      }
    }
    return rows;
  }
  async inspect() {
    await this.prerequisites();
    const r = await this.receipt(), views = await this.views();
    this.pending(views);
    await this.inventory(!!r);
    if (r) {
      if (hash(await this.active()) !== r.active) {
        throw new Error("Active network changed");
      }
      return r;
    }
    if (
      views.zones.some((x) => x.zone === this.p.zone) ||
      views.vnets.some((x) => x.vnet === this.p.vnet)
    ) throw new Error("Existing resource without receipt; no adoption");
    return null;
  }
  provision(): Promise<never> {
    // Unconditional, before receipt reads/writes, locks or API requests. Neither
    // approvals, compatibility strings nor injected API responses waive this.
    return Promise.reject(new Error(NAMESPACE_BLOCKED));
  }
  /** Retained protocol for future capability work; not a public behavior method. */
  protected async stagedProvision() {
    const existing = await this.inspect();
    if (existing) return existing;
    const initialInventory = hash(await this.inventory());
    const intent = {
      version: 1,
      owner: this.p.owner,
      plan: this.p,
      phase: "intent",
    };
    await this.persist(intent);
    // Lock POST defaults allow-pending=0 and fails atomically on ANY pending SDN changes.
    // Do not release on uncertainty: operator reconciliation owns recovery, never rollback.
    const token = await this.api.request("POST", "/cluster/sdn/lock", {
      "allow-pending": 0,
    });
    if (typeof token !== "string" || !token.length) {
      throw new Error("SDN lock capability unavailable/uncertain");
    }
    await this.prerequisites();
    if (hash(await this.inventory()) !== initialInventory) {
      throw new Error(
        "Node inventory changed before creation; retain intent and lock",
      );
    }
    const locked = await this.views();
    this.pending(locked);
    if (
      locked.zones.some((x) => x.zone === this.p.zone) ||
      locked.vnets.some((x) => x.vnet === this.p.vnet)
    ) {
      throw new Error(
        "Resource appeared before creation; retain intent and lock, no adoption",
      );
    }
    const d = this.desired();
    for (
      const [path, fields] of [["/cluster/sdn/zones", d.zone], [
        "/cluster/sdn/vnets",
        d.vnet,
      ], [`/cluster/sdn/vnets/${this.p.vnet}/subnets`, d.subnet]] as const
    ) {
      if (
        await this.api.request("POST", path, {
          ...fields,
          "lock-token": token,
        }) !== null
      ) throw new Error("Unexpected configuration response; retain state");
      const views = await this.views();
      this.pending(views, true);
      const kind = path.endsWith("/zones")
        ? "zones"
        : path.endsWith("/vnets")
        ? "vnets"
        : `subnets/${this.p.vnet}`;
      const expected = kind.startsWith("subnets/") ? this.subnetRead() : fields;
      const rows = views[kind].filter((x) =>
        x[Object.keys(fields)[0]] ===
          Object.values(
            expected,
          )[Object.keys(expected).indexOf(Object.keys(fields)[0])]
      );
      if (rows.length !== 1) {
        throw new Error("Created resource readback missing/ambiguous");
      }
      const { state, pending, ...actual } = rows[0];
      if (state !== "new") throw new Error("Created resource state changed");
      this.pendingRow({ ...actual, pending, state }, kind, fields);
    }
    const fw = `/cluster/sdn/vnets/${this.p.vnet}/firewall`;
    let rules = array(await this.api.request("GET", fw + "/rules"));
    const options = await this.api.request("GET", fw + "/options");
    const optionsDigest = apiDigest(options);
    if (rules.length || Object.keys(clean(options)).length) {
      throw new Error("Unexpected preexisting VNet firewall");
    }
    if (
      await this.api.request("PUT", fw + "/options", {
        enable: 1,
        policy_forward: "DROP",
        digest: optionsDigest,
      }) !== null
    ) throw new Error("Uncertain firewall write");
    exact(await this.api.request("GET", fw + "/options"), {
      enable: 1,
      policy_forward: "DROP",
    });
    for (const [pos, rule] of forwardRules(this.p).entries()) {
      // Re-read immediately before every insertion; CAS is over the rules list,
      // not the options or file digest. Empty list has no row carrying a digest.
      rules = array(await this.api.request("GET", fw + "/rules"));
      verifyRules(rules, forwardRules(this.p).slice(0, pos));
      if (
        await this.api.request("POST", fw + "/rules", {
          ...rule,
          pos,
          digest: ruleDigest(rules),
        }) !== null
      ) throw new Error("Uncertain VNet policy write");
      verifyRules(
        await this.api.request("GET", fw + "/rules"),
        forwardRules(this.p).slice(0, pos + 1),
      );
      exact(await this.api.request("GET", fw + "/options"), {
        enable: 1,
        policy_forward: "DROP",
      });
    }
    verifyRules(
      await this.api.request("GET", fw + "/rules"),
      forwardRules(this.p),
    );
    await this.prerequisites();
    this.pending(await this.views(), true);
    if (hash(await this.inventory()) !== initialInventory) {
      throw new Error("Node network inventory changed; retain intent and lock");
    }
    exact(await this.api.request("GET", fw + "/options"), {
      enable: 1,
      policy_forward: "DROP",
    });
    verifyRules(
      await this.api.request("GET", fw + "/rules"),
      forwardRules(this.p),
    );
    await this.api.task(
      await this.api.request("PUT", "/cluster/sdn", {
        "lock-token": token,
        "release-lock": 0,
      }),
    );
    // reloadnetworkall does not await per-node child tasks. Bounded active-state polling is mandatory.
    let active: any;
    for (let i = 0; i < 30; i++) {
      try {
        this.pending(await this.views());
        active = await this.active();
        break;
      } catch {
        if (i === 29) {
          throw new Error("Active SDN readback timeout; state/lock retained");
        }
        await new Promise((r) => setTimeout(r, 1000));
      }
    }
    if (
      await this.api.request("DELETE", "/cluster/sdn/lock", {
        "lock-token": token,
      }) !== null
    ) throw new Error("Uncertain lock release; no completion receipt");
    const complete = { ...intent, phase: "complete", active: hash(active) };
    await this.persist(complete);
    return complete;
  }
}
export const ManagedBinding = z.strictObject({
  plan: Plan,
  receipt: NetworkReceipt,
});
export const Arguments = z.strictObject({ connection: Connection, plan: Plan });
interface Context {
  globalArgs: unknown;
  readResource(name: string): Promise<unknown>;
  writeResource(kind: string, name: string, value: any): Promise<any>;
}
export const behavior = {
  type: "@mickmister/fireactions/network",
  version: "2026.12.12.1",
  globalArguments: Arguments,
  resources: {
    network: {
      description:
        "Durable sanitized network intent/completion, not packet acceptance",
      schema: NetworkReceipt,
      lifetime: "infinite",
      garbageCollection: 1,
    },
  },
  methods: Object.fromEntries(
    ["plan", "inspect", "provision"].map((method) => [method, {
      description:
        "Read-only diagnostics; provision DISABLED: complete namespace capability unavailable",
      arguments: z.strictObject({}),
      execute: async (_args: unknown, ctx: Context) => {
        let c: z.infer<typeof Arguments>;
        try {
          c = Arguments.parse(ctx.globalArgs);
        } catch {
          throw new Error("Invalid network arguments (values suppressed)");
        }
        validateConnection(c.connection);
        if (JSON.stringify(c.plan).includes(c.connection.tokenSecret)) {
          throw new Error(
            "Credential material in network plan; values suppressed",
          );
        }
        if (c.connection.node !== c.plan.node) throw new Error("Node mismatch");
        const manager = new ManagedNetwork(c.plan, new Api(c.connection), {
          read: () => ctx.readResource("network-receipt"),
          write: (v) => ctx.writeResource("network", "network-receipt", v),
        });
        if (method === "plan") {
          plan(c.plan);
          return { dataHandles: [], status: networkStatus };
        }
        if (method === "inspect") await manager.inspect();
        else await manager.provision();
        return { dataHandles: [], status: networkStatus };
      },
    }]),
  ),
};

export function forwardRules(
  p: NetworkPlan,
): Record<string, string | number>[] {
  return [
    { type: "forward", action: "DROP", enable: 1, source: "::/0" },
    { type: "forward", action: "DROP", enable: 1, dest: "::/0" },
    {
      type: "forward",
      action: "ACCEPT",
      enable: 1,
      source: p.operatorCidr,
      dest: p.dhcpStart,
      proto: "tcp",
      dport: "22",
    },
    ...["udp", "tcp"].map((proto) => ({
      type: "forward",
      action: "ACCEPT",
      enable: 1,
      source: p.dhcpStart,
      dest: p.dns,
      proto,
      dport: "53",
    })),
    ...p.updateAddresses.map((dest) => ({
      type: "forward",
      action: "ACCEPT",
      enable: 1,
      source: p.dhcpStart,
      dest,
      proto: "tcp",
      dport: "443",
    })),
  ];
}
export function verifyRules(value: unknown, desired: unknown[]) {
  const rows = array(value);
  const normalized = rows.map((row, i) => {
    const { digest: _digest, pos, ipversion, ...rule } = row;
    apiDigest(row);
    const expected = desired[i] as any;
    const family = (expected?.source ?? expected?.dest ?? "").includes(":")
      ? 6
      : 4;
    if (ipversion !== family) {
      throw new Error("Firewall computed IP version mismatch");
    }
    if (pos !== i) throw new Error("Firewall rule position mismatch");
    if (typeof rule.enable === "boolean") rule.enable = Number(rule.enable);
    return rule;
  });
  if (hash(normalized) !== hash(desired)) {
    throw new Error("Exact firewall policy drift");
  }
}
