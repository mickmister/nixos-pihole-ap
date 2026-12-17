// deno-lint-ignore-file no-explicit-any
// Test-only source-derived fixture. Not shipped in extensions/fireactions.yaml.
// Subnets shapes: pve-network 85b2918990327e92d1ced1933e04c595b2de4800
// sdn_subnets_config/api_get_subnet; Firewall digest/computed fields:
// pve-firewall 2afc3160e853f92e369b58bc4af668ab4c9cdb5c.
import { createHash } from "node:crypto";
import { ManagedNetwork } from "./managed-network.ts";
export const p = {
  owner: "11111111-1111-4111-8111-111111111111",
  node: "nodea",
  zone: "isola",
  vnet: "isolv",
  subnet: "10.254.80.0/24",
  gateway: "10.254.80.1",
  dhcpStart: "10.254.80.10",
  dhcpEnd: "10.254.80.10",
  operatorCidr: "192.168.50.10/32",
  managementCidrs: ["192.168.50.0/24"],
  route: {
    reference: "test-route",
    source: "192.168.50.10/32",
    destination: "10.254.80.0/24",
    approvedBy: "test operator",
  },
  dns: "1.1.1.1",
  updateAddresses: ["8.8.8.8"],
  services: {
    reference: "test-service-preflight",
    approvedBy: "test operator",
    dnsmasqReady: true as const,
  },
  compatibility: {
    review: "synthetic source-contract test, not target compatibility",
    pveVersion: "9.1",
    dnsmasq: "2.91-1",
    network: "1.2.0",
    firewall: "1.2.0",
    networkSource: "85b2918990327e92d1ced1933e04c595b2de4800" as const,
    firewallSource: "2afc3160e853f92e369b58bc4af668ab4c9cdb5c" as const,
  },
  exclusiveCommissioning: true as const,
};
const ownerMac = "02:" +
  createHash("sha256").update(JSON.stringify(p.owner)).digest("hex").slice(
    0,
    10,
  ).match(/../g)!.join(":");
export const zone = {
  zone: "isola",
  type: "simple",
  nodes: "nodea",
  dhcp: "dnsmasq",
  ipam: "pve",
};
export const vnet = {
  vnet: "isolv",
  type: "vnet",
  zone: "isola",
  "isolate-ports": 1,
  mac: ownerMac,
  alias: `fireactions-managed:${p.owner}`,
};
const identity = {
  id: "isola-10.254.80.0-24",
  zone: "isola",
  network: "10.254.80.0",
  mask: "24",
  cidr: "10.254.80.0/24",
};
const overlay = {
  gateway: "10.254.80.1",
  snat: 1,
  "dhcp-dns-server": "1.1.1.1",
  "dhcp-range": ["start-address=10.254.80.10,end-address=10.254.80.10"],
};
export const subnet = {
  type: "subnet",
  vnet: "isolv",
  subnet: "isola-10.254.80.0-24",
  ...identity,
  ...overlay,
  "dhcp-range": [{
    "start-address": "10.254.80.10",
    "end-address": "10.254.80.10",
  }],
};
export const bridge = {
  iface: "isolv",
  type: "bridge",
  active: 1,
  autostart: 1,
  method: "static",
  address: "10.254.80.1",
  netmask: "24",
  cidr: "10.254.80.1/24",
  bridge_ports: "none",
  bridge_stp: "off",
  bridge_fd: "0",
  hwaddress: ownerMac,
};
const sha1 = (s: string) => createHash("sha1").update(s).digest("hex");
function revision(rows: any[]): string {
  return sha1(
    rows.map((r) => Object.keys(r).sort().map((k) => `${k}:${r[k]}\n`).join(""))
      .join(""),
  );
}
// INJECTED FUTURE capability for offline protocol tests ONLY. This subclass is
// excluded from distribution. No production provision path invokes stagedProvision.
class FutureCapabilityProtocol extends ManagedNetwork {
  runStaged() {
    return this.stagedProvision();
  }
  protected override runtimeEvidence(): Promise<unknown> {
    return Promise.resolve(bridge); // invented fixture evidence, NOT API proof
  }
}
export class Fixture {
  rows: Record<string, any[]> = {
    zones: [],
    vnets: [],
    controllers: [],
    ipams: [],
    dns: [],
  };
  writes: any[] = [];
  receipt: any = null;
  failPersist = false;
  failTask = false;
  malformed = false;
  backend = true;
  version = "9.1";
  badAcl = false;
  rules: any[] = [];
  options: any = {};
  applied = false;
  manager() {
    return new FutureCapabilityProtocol(p, this, {
      read: () => Promise.resolve(structuredClone(this.receipt)),
      write: (v) => {
        if (this.failPersist) throw new Error("store failure");
        this.receipt = structuredClone(v);
        return Promise.resolve(null);
      },
    });
  }
  task(value: unknown): Promise<void> {
    if (this.failTask || value !== "UPID:nodea:1") {
      throw new Error("task failure");
    }
    return Promise.resolve();
  }
  request(method: string, path: string, fields?: any): Promise<any> {
    return Promise.resolve(
      structuredClone(this.dispatch(method, path, fields)),
    );
  }
  dispatch(method: string, path: string, fields?: any): any {
    if (method !== "GET") {
      this.writes.push([method, path, fields]);
      if (path === "/cluster/sdn/lock") {
        return method === "POST" ? "opaque-lock" : null;
      }
      if (path === "/cluster/sdn") {
        this.applied = true;
        for (const rows of Object.values(this.rows)) {
          for (const row of rows) {
            Object.assign(row, row.pending);
            delete row.pending;
            delete row.state;
          }
        }
        return "UPID:nodea:1";
      }
      if (path.endsWith("/firewall/options")) {
        if (fields.digest !== revision([this.options])) {
          throw new Error("digest conflict");
        }
        const { digest: _digest, ...rest } = fields;
        this.options = rest;
        return null;
      }
      if (path.endsWith("/firewall/rules")) {
        if (fields.digest !== revision(this.rules)) {
          throw new Error("digest conflict");
        }
        const { digest: _digest, pos: _pos, ...rest } = fields;
        this.rules.push({
          ...rest,
          ipversion: (rest.source ?? rest.dest).includes(":") ? 6 : 4,
        });
        return null;
      }
      if (path.endsWith("/zones")) {
        this.rows.zones.push({
          zone: "isola",
          type: "simple",
          pending: { nodes: "nodea", dhcp: "dnsmasq", ipam: "pve" },
          state: "new",
        });
      } else if (path.endsWith("/vnets")) {
        const { vnet: _vnet, type: _type, ...pending } = vnet;
        this.rows.vnets.push({
          vnet: "isolv",
          type: "vnet",
          pending,
          state: "new",
        });
      } else {this.rows["subnets/isolv"] = [{
          type: "subnet",
          vnet: "isolv",
          subnet: "isola-10.254.80.0-24",
          ...identity,
          "dhcp-range": [],
          pending: structuredClone(overlay),
          state: "new",
        }];}
      return null;
    }
    if (path === "/version") return { version: this.version };
    if (path === "/nodes") return [{ node: "nodea", status: "online" }];
    if (path.startsWith("/access/permissions?")) {
      const exact = decodeURIComponent(path.split("path=")[1]);
      return {
        [exact]: this.badAcl ? {} : {
          "SDN.Allocate": 0,
          "SDN.Audit": 1,
          "Sys.Audit": 0,
          "VM.Audit": 1,
        },
      };
    }
    if (path.endsWith("/apt/versions")) {
      return [["dnsmasq", "2.91-1"], ["libpve-network-perl", "1.2.0"], [
        "proxmox-firewall",
        "1.2.0",
      ]].map(([Package, OldVersion]) => ({
        Package,
        OldVersion,
        CurrentState: "Installed",
      })); // synthetic installed values, NOT release compatibility evidence
    }
    if (path.endsWith("/services")) {
      return [{
        service: this.backend ? "proxmox-firewall" : "pve-firewall",
        state: "running",
      }];
    }
    if (path === "/nodes/nodea/firewall/options") {
      return { nftables: 1, enable: 1 };
    }
    if (path === "/cluster/firewall/options") return { enable: 1 };
    if (path.endsWith("/firewall/options")) {
      return { ...this.options, digest: revision([this.options]) };
    }
    if (path.endsWith("/firewall/rules")) {
      return this.rules.map((r, pos) => ({
        ...r,
        pos,
        digest: revision(this.rules),
      }));
    }
    if (path.endsWith("/sdn/zones")) {
      return [{ zone: "isola", status: "available" }];
    }
    if (path.endsWith("/network")) return this.applied ? [bridge] : [];
    if (path.endsWith("/network?type=include_sdn")) {
      return this.applied
        ? [{
          iface: "isolv",
          type: "vnet",
          active: 1,
          ipam: 1,
          vlanaware: 0,
          comments: vnet.alias,
        }]
        : [];
    }
    if (/\/(qemu|lxc)$/.test(path)) return [];
    if (path.includes("?pending=1")) {
      if (this.malformed) return null;
      const key = path.includes("/subnets")
        ? "subnets/isolv"
        : path.split("?")[0].split("/").at(-1)!;
      return this.rows[key] ?? [];
    }
    if (path.includes("?running=1")) {
      return path.includes("/subnets/")
        ? subnet
        : path.includes("/zones/")
        ? zone
        : vnet;
    }
    throw new Error("Unexpected fixture path " + path);
  }
}
