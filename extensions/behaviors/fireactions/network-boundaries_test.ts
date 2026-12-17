// Production refusal and source-contract regressions. Staged calls explicitly
// inject FUTURE inventory capability and do NOT certify production provisioning.
import { strict as a } from "node:assert";
import {
  connectedPrefixes,
  ManagedNetwork,
  networkStatus,
} from "./managed-network.ts";
import { bridge, Fixture, p } from "./network-fixture.ts";

Deno.test("production provision unavailable: no API, receipt intent, lock or mutation; assertions cannot bypass", async () => {
  for (const receipt of [null, { phase: "complete" }, { phase: "intent" }]) {
    let calls = 0;
    const m = new ManagedNetwork(p, {
      request: () => {
        calls++;
        throw new Error("unexpected API");
      },
      task: () => {
        calls++;
        throw new Error("unexpected task");
      },
    }, {
      read: () => {
        calls++;
        return Promise.resolve(receipt);
      },
      write: () => {
        calls++;
        throw new Error("unexpected intent");
      },
    });
    await a.rejects(() => m.provision(), /DISABLED.*namespace/);
    a.equal(calls, 0);
  }
  a.equal(networkStatus.provision, "disabled");
});

Deno.test("R2 exact upstream new subnet top-level type AND vnet, strict overlay and running", async () => {
  const f = new Fixture();
  await f.manager().runStaged(); // INJECTED FUTURE capability, not public success
  a.equal(f.receipt.phase, "complete");
  for (const mutation of ["missing", "overlay", "wrong"]) {
    const bad = new Fixture(), original = bad.dispatch.bind(bad);
    bad.dispatch = (method, path, fields) => {
      const out = original(method, path, fields);
      if (method === "GET" && path.includes("/subnets?pending=1")) {
        for (const row of out) {
          if (mutation === "missing") delete row.vnet;
          if (mutation === "overlay") {
            row.pending.vnet = row.vnet;
            delete row.vnet;
          }
          if (mutation === "wrong") row.vnet = "other";
        }
      }
      return out;
    };
    await a.rejects(() => bad.manager().runStaged());
    a.equal(bad.applied, false);
    a.equal(bad.writes.some((w) => w[1].includes("/firewall/")), false);
  }
});

Deno.test("R4b QEMU AND LXC current/pending hidden attachments, malformed/duplicate net strings: no intent", async () => {
  for (const kind of ["qemu", "lxc"]) {
    const other = kind === "qemu"
      ? "virtio=02:00:00:00:00:01,bridge=other"
      : "name=eth0,bridge=other";
    const attached = other.replace("bridge=other", `bridge=${p.vnet}`);
    for (
      const state of [
        "current",
        "pending",
        "duplicate",
        "malformed",
        "ambiguous",
      ]
    ) {
      const f = new Fixture(),
        original = f.dispatch.bind(f),
        reads: string[] = [];
      f.dispatch = (method, path, fields) => {
        if (method === "GET") reads.push(path);
        if (path === `/nodes/nodea/${kind}`) {
          return [{ vmid: 900, status: "running" }];
        }
        if (path === `/nodes/nodea/${kind}/900/config?current=1`) {
          return { net0: state === "current" ? attached : other };
        }
        if (path === `/nodes/nodea/${kind}/900/config`) return { net0: other };
        if (path === `/nodes/nodea/${kind}/900/pending`) {
          return [{
            key: "net0",
            value: other,
            pending: state === "pending"
              ? attached
              : state === "duplicate"
              ? other + ",bridge=second"
              : state === "malformed"
              ? other + ",broken"
              : state === "ambiguous"
              ? other + ",bridge =isolv"
              : other,
          }];
        }
        return original(method, path, fields);
      };
      // Exercise inspection directly: production refusal alone would be vacuous.
      await a.rejects(() => f.manager().inspect());
      a.equal(f.receipt, null);
      a.equal(f.writes.length, 0);
      a.ok(reads.includes(`/nodes/nodea/${kind}/900/config?current=1`));
      if (state !== "current") {
        a.ok(reads.includes(`/nodes/nodea/${kind}/900/pending`));
      }
    }
  }
});

Deno.test("R4b repeat before staged apply and completed inspection, not only pre-intent", async () => {
  for (const when of ["preapply", "complete"]) {
    const f = new Fixture(), original = f.dispatch.bind(f);
    if (when === "complete") await f.manager().runStaged();
    const count = f.writes.length;
    f.dispatch = (method, path, fields) => {
      if (when === "complete" || f.rules.length === 6) {
        if (path === "/nodes/nodea/qemu") return [{ vmid: 900 }];
        if (path === "/nodes/nodea/qemu/900/config?current=1") {
          return { net0: `virtio=02:00:00:00:00:01,bridge=${p.vnet}` };
        }
      }
      return original(method, path, fields);
    };
    if (when === "complete") {
      await a.rejects(() => f.manager().inspect());
      a.equal(f.writes.length, count);
    } else {
      await a.rejects(() => f.manager().runStaged());
      a.equal(f.applied, false);
      a.equal(f.receipt.phase, "intent");
    }
  }
});

Deno.test("R4c connected prefixes normalize host CIDR and dotted masks; contradictions refuse before intent", async () => {
  a.deepEqual(
    connectedPrefixes({
      address: "10.254.0.1",
      netmask: "255.255.0.0",
      cidr: "10.254.0.1/16",
    }),
    ["10.254.0.0/16"],
  );
  for (
    const metadata of [
      { address: "10.254.0.1", netmask: "16", cidr: "10.254.0.1/16" },
      { address: "10.254.0.1", netmask: "255.255.0.0" },
      { cidr: "10.254.0.1/16" },
      { address: "192.168.50.1", netmask: "24", cidr: "192.168.50.1/16" },
      { address: "192.168.50.1", netmask: "255.0.255.0" },
      { address: "192.168.50.1" },
      { address: "192.168.50.1", netmask: "24", cidr: "192.168.51.1/24" },
    ]
  ) {
    const f = new Fixture(), original = f.dispatch.bind(f);
    f.dispatch = (method, path, fields) =>
      path === "/nodes/nodea/network"
        ? [{ iface: "vmbr9", type: "bridge", ...metadata }]
        : original(method, path, fields);
    await a.rejects(() => f.manager().inspect());
    a.equal(f.receipt, null);
    a.equal(f.writes.length, 0);
  }
});

Deno.test("R4c connected overlap appearing immediately pre-apply stops staged apply", async () => {
  const f = new Fixture(), original = f.dispatch.bind(f);
  f.dispatch = (method, path, fields) =>
    path === "/nodes/nodea/network" && f.rules.length === 6
      ? [{ iface: "vmbr9", address: "10.254.0.1", netmask: "255.255.0.0" }]
      : original(method, path, fields);
  await a.rejects(() => f.manager().runStaged(), /connected prefix/);
  a.equal(f.applied, false);
  a.equal(f.receipt.phase, "intent");
});

Deno.test("real parser response accepted as partial diagnostic only; never required synthetic desired bridge", async () => {
  const f = new Fixture(), original = f.dispatch.bind(f);
  const { hwaddress: _hw, ...rest } = bridge;
  f.dispatch = (method, path, fields) =>
    path === "/nodes/nodea/network"
      ? [{
        ...rest,
        bridge_ports: "",
        method6: "manual",
        families: ["inet"],
        priority: 2,
        options: [`hwaddress ${bridge.hwaddress}`],
      }]
      : original(method, path, fields);
  await f.manager().inventory(true);
  await a.rejects(() => f.manager().provision(), /DISABLED/);
  a.equal(f.receipt, null);
  a.equal(f.writes.length, 0);
});
