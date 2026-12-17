// Offline staged protocol tests inject FUTURE runtime evidence; production provision is DISABLED.
import { forwardRules, hash, plan } from "./managed-network.ts";
import { Installer } from "./appliance.ts";
import { fixture } from "./appliance-fixture.ts";
function assert(v: unknown, message = "assertion failed"): asserts v {
  if (!v) throw new Error(message);
}
async function rejects(fn: () => unknown) {
  let failed = false;
  try {
    await fn();
  } catch {
    failed = true;
  }
  assert(failed, "expected rejection");
}
import { Fixture, p } from "./network-fixture.ts";
Deno.test("INJECTED FUTURE inventory only — staged protocol: documented null writes, pending overlays, lock/apply, active readback, exact no-write rerun", async () => {
  const f = new Fixture(), m = f.manager();
  assert(await m.inspect() === null);
  const result = await m.runStaged();
  assert(result.phase === "complete");
  const count = f.writes.length;
  assert(f.writes[0][1] === "/cluster/sdn/lock");
  assert(
    f.writes.some((x) => x[1] === "/cluster/sdn" && x[2]["release-lock"] === 0),
  );
  assert(
    hash(f.rules.map(({ ipversion: _ipversion, ...r }) => r)) ===
      hash(forwardRules(plan(p))),
  );
  await m.runStaged();
  assert(f.writes.length === count);
  f.rules[2].source = "0.0.0.0/0";
  await rejects(() => m.runStaged());
  assert(f.writes.length === count);
});
Deno.test("no API mutations on prerequisites, collisions, malformed collections, pending unrelated changes", async () => {
  for (
    const alter of [
      (f: Fixture) => {
        f.backend = false;
      },
      (f: Fixture) => {
        f.version = "8.4";
      },
      (f: Fixture) => {
        f.badAcl = true;
      },
      (f: Fixture) => {
        f.malformed = true;
      },
      (f: Fixture) => {
        f.rows.zones.push({ zone: p.zone });
      },
      (f: Fixture) => {
        f.rows.controllers.push({
          controller: "other",
          state: "changed",
          pending: {},
        });
      },
    ]
  ) {
    const f = new Fixture();
    alter(f);
    await rejects(() => f.manager().runStaged());
    assert(f.writes.length === 0);
  }
});
Deno.test("missing, partial, mismatched, persistence failure, task failure retain resources and never complete", async () => {
  const f = new Fixture();
  f.failPersist = true;
  await rejects(() => f.manager().runStaged());
  assert(f.writes.length === 0);
  const t = new Fixture();
  t.failTask = true;
  await rejects(() => t.manager().runStaged());
  assert(t.receipt.phase === "intent");
  const count = t.writes.length;
  await rejects(() => t.manager().runStaged());
  assert(t.writes.length === count);
  t.receipt = null;
  await rejects(() => t.manager().runStaged());
  assert(t.writes.length === count);
  const g = new Fixture();
  await g.manager().runStaged();
  g.receipt.plan.route.reference = "substitution";
  const before = g.writes.length;
  await rejects(() => g.manager().runStaged());
  assert(g.writes.length === before);
});
Deno.test("IPv4/IPv6, route, host, private, ambiguous CIDR/range and unbounded source rejection", async () => {
  for (
    const change of [
      { dns: "169.254.169.254" },
      { updateAddresses: ["192.168.50.1"] },
      { updateAddresses: ["::1"] },
      { operatorCidr: "0.0.0.0/0" },
      { subnet: "10.254.80.1/24" },
      { dhcpEnd: "10.254.80.20" },
      { gateway: "10.254.80.10" },
      { managementCidrs: ["10.254.80.0/24"] },
      { route: { ...p.route, source: "192.168.50.0/24" } },
      { updateAddresses: [] },
    ]
  ) await rejects(() => plan({ ...p, ...change }));
});

Deno.test("managed binding refuses before image staging, VM create, start or guest actions", async () => {
  const f = new Fixture();
  const receipt = await f.manager().runStaged();
  const { c } = fixture();
  c.owner = p.owner;
  c.connection.node = p.node;
  Object.assign(c.network, {
    zone: p.zone,
    vnet: p.vnet,
    gateway: p.gateway,
    operatorCidr: p.operatorCidr,
  });
  c.managedNetwork = { plan: p, receipt };
  const count = f.writes.length;
  await rejects(() => new Installer(c, f).install());
  assert(f.writes.length === count);
});
