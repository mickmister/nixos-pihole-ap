// Offline staged protocol tests inject FUTURE runtime evidence; production provision is DISABLED.
// deno-lint-ignore-file no-explicit-any require-await
import { strict as a } from "node:assert";
import { bridge, Fixture, p } from "./network-fixture.ts";
import { fixture } from "./appliance-fixture.ts";
import { digest, Installer, validDhcpRanges } from "./appliance.ts";
import { Api } from "./transport.ts";
import { EMPTY_RULE_DIGEST } from "./managed-network.ts";

Deno.test("R2 source-derived subnet identity, pending, running and computed firewall fields; unknowns refused", async () => {
  const f = new Fixture();
  await f.manager().runStaged();
  a.equal(f.receipt.phase, "complete");
  for (const field of ["id", "zone", "network", "mask", "cidr", "unknown"]) {
    const bad = new Fixture(), original = bad.dispatch.bind(bad);
    bad.dispatch = (method, path, fields) => {
      const out = original(method, path, fields);
      if (method === "GET" && path.includes("/subnets?pending=1")) {
        return out.map((r: any) => ({ ...r, [field]: "foreign" }));
      }
      return out;
    };
    await a.rejects(() => bad.manager().runStaged());
    a.equal(bad.applied, false);
    a.equal(bad.receipt.phase, "intent");
    a.equal(bad.writes.some((w) => w[1].endsWith("/firewall/options")), false);
  }
  for (const field of ["ipversion", "pos", "digest", "unknown"]) {
    const bad = new Fixture(), original = bad.dispatch.bind(bad);
    bad.dispatch = (method, path, fields) => {
      const out = original(method, path, fields);
      return method === "GET" && path.endsWith("/firewall/rules")
        ? out.map((r: any) => ({ ...r, [field]: "foreign" }))
        : out;
    };
    await a.rejects(() => bad.manager().runStaged());
    a.equal(bad.applied, false);
  }
});
Deno.test("R5 option and EVERY rule insertion race retains intent/lock, never applies", async () => {
  for (const insertion of [-1, 0, 1, 2, 3, 4, 5]) {
    const f = new Fixture(), original = f.dispatch.bind(f);
    let hit = false;
    f.dispatch = (method, path, fields) => {
      if (
        method === "PUT" && path.endsWith("/firewall/options") &&
        insertion === -1
      ) {
        f.options = { enable: 0, policy_forward: "ACCEPT" };
        hit = true;
      }
      if (
        method === "POST" && path.endsWith("/firewall/rules") &&
        fields.pos === insertion
      ) {
        f.rules.push({
          type: "forward",
          action: "ACCEPT",
          enable: 1,
          source: "0.0.0.0/0",
          ipversion: 4,
        });
        hit = true;
      }
      return original(method, path, fields);
    };
    await a.rejects(() => f.manager().runStaged(), /digest conflict/);
    a.equal(hit, true);
    a.equal(f.applied, false);
    a.equal(f.receipt.phase, "intent");
    a.equal(f.writes.some((w) => w[0] === "DELETE"), false);
    if (insertion === -1) a.equal(f.options.enable, 0);
  }
  const f = new Fixture();
  await f.manager().runStaged();
  const first = f.writes.find((w) => w[1].endsWith("/rules"));
  a.equal(first[2].digest, EMPTY_RULE_DIGEST);
  a.equal(EMPTY_RULE_DIGEST, "da39a3ee5e6b4b0d3255bfef95601890afd80709");
});
Deno.test("R4 local bridge/NIC/dummy/OVS collision and foreign VM/CT attachments refuse before intent", async () => {
  for (const kind of ["bridge", "eth", "unknown", "OVSBridge", "qemu", "lxc"]) {
    const f = new Fixture(), original = f.dispatch.bind(f);
    f.dispatch = (method, path, fields) => {
      if (
        method === "GET" && path.endsWith("/network") &&
        !["qemu", "lxc"].includes(kind)
      ) {
        return [{
          ...bridge,
          type: kind,
          bridge_ports: "eth9",
          address: "192.168.50.1",
        }];
      }
      if (path.endsWith(`/${kind}`)) return [{ vmid: 999 }];
      if (path.includes(`/${kind}/999/config`)) {
        return {
          net0: kind === "lxc"
            ? `name=eth0,bridge=${p.vnet}`
            : `virtio=02:00:00:00:00:01,bridge=${p.vnet}`,
        };
      }
      return original(method, path, fields);
    };
    await a.rejects(() => f.manager().runStaged());
    a.equal(f.writes.length, 0);
    a.equal(f.receipt, null);
  }
  const f = new Fixture();
  await f.manager().runStaged();
  const count = f.writes.length, original = f.dispatch.bind(f);
  f.dispatch = (method, path, fields) =>
    path.endsWith("/network")
      ? [{ ...bridge, address: "192.168.50.1" }]
      : original(method, path, fields);
  await a.rejects(() => f.manager().runStaged());
  a.equal(f.writes.length, count);
});
Deno.test("R4 late namespace collision and R5 final policy drift prevent global apply", async () => {
  for (const kind of ["interface", "options", "rules"]) {
    const f = new Fixture(), original = f.dispatch.bind(f);
    let injected = false;
    f.dispatch = (method, path, fields) => {
      // Second prerequisites check after all six rules is immediately pre-apply.
      if (method === "GET" && path === "/version" && f.rules.length === 6) {
        injected = true;
        if (kind === "options") f.options.policy_forward = "ACCEPT";
        if (kind === "rules") f.rules[0].action = "ACCEPT";
      }
      if (injected && kind === "interface" && path.endsWith("/network")) {
        return [bridge];
      }
      return original(method, path, fields);
    };
    await a.rejects(() => f.manager().runStaged());
    a.equal(injected, true);
    a.equal(f.applied, false);
    a.equal(f.receipt.phase, "intent");
  }
});
Deno.test("R5 late completion storage failure retains intent and no-write retry", async () => {
  const f = new Fixture(), m = f.manager();
  m.store.write = async (v: any) => {
    if (v.phase === "complete") throw new Error("late storage failure");
    f.receipt = structuredClone(v);
  };
  await a.rejects(() => m.runStaged(), /late storage failure/);
  a.equal(f.receipt.phase, "intent");
  const count = f.writes.length;
  await a.rejects(() => f.manager().runStaged(), /Incomplete/);
  a.equal(f.writes.length, count);
});
Deno.test("R3 parsed DHCP strictness, ordering, subnet bounds and no request-string compatibility", () => {
  const { snapshot } = fixture();
  a.equal(validDhcpRanges(snapshot.subnet), true);
  for (
    const ranges of [
      ["start-address=192.0.2.20,end-address=192.0.2.40"],
      [{
        "start-address": "192.0.2.20",
        "end-address": "192.0.2.40",
        extra: 1,
      }],
      [{ "start-address": "192.0.2.50", "end-address": "192.0.2.40" }],
      [{ "start-address": "192.0.2.0", "end-address": "192.0.2.40" }],
      [{ "start-address": "192.0.2.20", "end-address": "192.0.3.40" }],
      [{ "start-address": "192.0.2.20", "end-address": "192.0.2.40" }, {
        "start-address": "192.0.2.30",
        "end-address": "192.0.2.50",
      }],
    ]
  ) {
    a.equal(
      validDhcpRanges({ ...snapshot.subnet, "dhcp-range": ranges }),
      false,
    );
  }
});
Deno.test("R3 real managed snapshot is inspectable only with fresh approval; owned marker prevents optional-binding downgrade", async () => {
  const f = new Fixture();
  await f.manager().runStaged();
  const active = await f.manager().active();
  const { c } = fixture();
  Object.assign(c.network, {
    zone: p.zone,
    vnet: p.vnet,
    subnet: "isola-10.254.80.0-24",
    gateway: p.gateway,
    operatorCidr: p.operatorCidr,
  });
  const snapshot = {
    vnet: active.values[1],
    zone: active.values[0],
    subnet: active.values[2],
    backend: "dnsmasq",
    pending: [],
    policy: active.rules,
    policyOptions: active.options,
  };
  c.network.revision = c.network.approval.revision = digest(snapshot);
  c.network.policyRulesSha256 = digest(snapshot.policy);
  const original = f.dispatch.bind(f);
  f.dispatch = (method, path, fields) => {
    if (path === `/cluster/sdn/vnets/${p.vnet}`) return snapshot.vnet;
    if (path === `/cluster/sdn/zones/${p.zone}`) return snapshot.zone;
    if (path.includes("/subnets/")) return snapshot.subnet;
    return original(method, path, fields);
  };
  const count = f.writes.length;
  await a.rejects(() => new Installer(c, f).network(), /requires binding/);
  a.equal(f.writes.length, count);
  // This is intentional: actual managed snapshot cannot become externally
  // isolated merely through approval labels. No successful commissioning claim.
});
Deno.test("node pending changes response metadata cannot be silently discarded", async () => {
  const { c } = fixture();
  const api = new Api(
    c.connection,
    async () => ({
      success: true,
      stdout: new TextEncoder().encode(
        JSON.stringify({ data: [], changes: "interfaces.new diff" }),
      ),
    }),
  );
  await a.rejects(
    () => api.request("GET", "/nodes/node/network"),
    /details suppressed/,
  );
});
