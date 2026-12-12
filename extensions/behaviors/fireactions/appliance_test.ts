// deno-lint-ignore-file no-explicit-any require-await
import { strict as a } from "node:assert";
import { Api, validateConnection } from "./transport.ts";
import {
  Config,
  digest,
  Installer,
  type ReceiptStore,
  settings,
} from "./appliance.ts";
const enc = (v: unknown) =>
  new TextEncoder().encode(JSON.stringify({ data: v }));
export function fixture(file = "/tmp/example.qcow2"): any {
  const wire = Buffer.concat([
    Buffer.from([0, 0, 0, 11]),
    Buffer.from("ssh-ed25519"),
    Buffer.from([0, 0, 0, 32]),
    Buffer.alloc(32, 1),
  ]);
  const policy = [{ enable: 1, action: "ACCEPT", source: "192.0.2.0/24" }];
  const snapshot = {
    vnet: { vnet: "isolated", zone: "test" },
    zone: { zone: "test", type: "simple", dhcp: "dnsmasq" },
    subnet: {
      subnet: "test-subnet",
      gateway: "192.0.2.1",
      snat: 1,
      "dhcp-range": ["start-address=192.0.2.20,end-address=192.0.2.40"],
    },
    backend: "dnsmasq",
    pending: [],
    policy,
    policyOptions: { enable: 1, policy_forward: "DROP" },
  };
  const c: any = {
    connection: {
      apiUrl: "https://pve.example.invalid:8006",
      node: "node",
      skipTlsVerify: false,
      tokenId: "test@pve!installer",
      tokenSecret: "not-a-real-token",
    },
    vmid: 123,
    vmName: "appliance",
    owner: "12345678-1234-4234-8234-123456789abc",
    cores: 2,
    memoryMiB: 2048,
    osDiskGiB: 8,
    diskStorage: "local",
    importStorage: "local",
    publicKey: "ssh-ed25519 " + wire.toString("base64"),
    network: {
      mode: "existing-isolated",
      vnet: "isolated",
      zone: "test",
      subnet: "test-subnet",
      dhcpServer: "dnsmasq",
      gateway: "192.0.2.1",
      snat: 1,
      revision: digest(snapshot),
      policyRulesSha256: digest(policy),
      operatorCidr: "192.0.2.0/24",
      approval: {
        revision: digest(snapshot),
        approvedBy: "external reviewer",
        operatorRoute: "reviewed route",
        isolationPolicy: "reviewed negative packet tests",
      },
    },
    release: {
      sourceRevision: "a".repeat(40),
      assetId: "reviewed-release/disk",
      sha256: digest("disk"),
      localDisk: file,
      virtualSizeGiB: 4,
      updateFlake: "github:example/appliance/accepted#appliance",
      bootstrapContract: "fireactions-management0-v1",
    },
  };
  c.release.buildRecord = {
    sha256: c.release.sha256,
    sourceRevision: c.release.sourceRevision,
    updateFlake: c.release.updateFlake,
    managementInterface: "management0",
    contract: "fireactions-management0-v1",
  };
  return { c, snapshot };
}
class Mock implements ReceiptStore {
  saved: any = null;
  failReceipt = false;
  aclValue: any = 1;
  aclMissing = false;
  aclShape: any = undefined;
  async read() {
    return structuredClone(this.saved);
  }
  async write(value: any) {
    if (this.failReceipt && value.phase === "bound") {
      throw new Error("receipt disk failure");
    }
    this.saved = structuredClone(value);
  }
  writes: string[] = [];
  vm: any;
  running = false;
  content: any[] = [];
  failTask = false;
  ready = true;
  badReadback = false;
  constructor(readonly c: any, readonly s: any) {}
  async task(upid: unknown) {
    if (typeof upid !== "string") throw new Error("Invalid task identity");
    if (this.failTask) throw new Error("Task canceled");
  }
  async request(
    method: string,
    path: string,
    fields?: any,
    upload?: any,
  ): Promise<any> {
    if (method !== "GET") this.writes.push(path);
    if (path === "/cluster/sdn/vnets/isolated") return this.s.vnet;
    if (path === "/cluster/sdn/zones/test") return this.s.zone;
    if (path.includes("/subnets/")) return this.s.subnet;
    if (path.endsWith("/sdn/zones")) {
      return [{ zone: "test", status: "available" }];
    }
    if (path.endsWith("/firewall/rules")) return this.s.policy;
    if (path.endsWith("/firewall/options")) return this.s.policyOptions;
    if (path.startsWith("/access/permissions?path=")) {
      if (this.aclShape !== undefined) return this.aclShape;
      const permissions: any = {
        "/vms/123": Object.fromEntries(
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
          ].map((k) => [k, 1]),
        ),
        "/sdn/zones/test": { "SDN.Allocate": 1, "SDN.Audit": 1 },
        "/sdn/zones/test/isolated": { "SDN.Use": 1, "SDN.Audit": 1 },
        "/storage/local": {
          "Datastore.AllocateSpace": 1,
          "Datastore.AllocateTemplate": 1,
          "Datastore.Allocate": 1,
        },
      };
      const requested = decodeURIComponent(path.split("?path=")[1]);
      return {
        [requested]: this.aclMissing ? {} : Object.fromEntries(
          Object.keys(permissions[requested]).map((k) => [k, this.aclValue]),
        ),
      };
    }
    if (path.endsWith("/network")) {
      return [{ iface: "isolated", active: 1, type: "bridge" }];
    }
    if (path === "/cluster/resources?type=vm") {
      return this.vm ? [{ vmid: 123, node: "node", type: "qemu" }] : [];
    }
    if (path.includes("/content?vmid=")) {
      return [{
        volid: this.vm.virtio0.split(",").find((s: string) =>
          s.startsWith("local:")
        ) ??
          this.vm.virtio0.split("file=")[1]?.split(",")[0],
        size: (this.vm.virtio0.includes("size=8G") ? 8 : 4) * 1024 ** 3,
      }];
    }
    if (path.endsWith("/content")) return this.content;
    if (path === "/storage/local") return { type: "dir", content: "import" };
    if (path.endsWith("/upload")) {
      a.equal(upload.sha256, this.c.release.sha256);
      this.content.push({ volid: `local:import/${upload.filename}` });
      return "UPID:node:upload";
    }
    if (path === "/nodes/node/qemu") {
      a.match(fields.description, /owner=.* release=.* config=/);
      this.vm = {
        digest: "a".repeat(40),
        ...Object.fromEntries(
          Object.entries(fields).filter(([k]) => k !== "vmid"),
        ),
        net0: "virtio=AA:BB:CC:DD:EE:FF,bridge=isolated,firewall=1",
        virtio0: "local:vm-123-disk-0,size=4G",
      };
      return "UPID:node:create";
    }
    if (path.endsWith("/config")) return this.vm;
    if (path.endsWith("/resize")) {
      this.vm.virtio0 = "local:vm-123-disk-0,size=8G";
      return "UPID:node:resize";
    }
    if (path.endsWith("/pending")) return [];
    if (path.endsWith("/status/current")) {
      return { status: this.running ? "running" : "stopped" };
    }
    if (path.endsWith("/status/start")) {
      this.running = true;
      return "UPID:node:start";
    }
    if (path.endsWith("/agent/ping")) {
      if (!this.ready) throw 0;
      return {};
    }
    if (path.endsWith("/agent/exec")) {
      a.equal(
        fields.command[0],
        "/run/current-system/sw/bin/fireactions-commission",
      );
      return { pid: 1 };
    }
    if (path.includes("exec-status")) {
      const key = this.c.publicKey;
      const crypto = await import("node:crypto");
      return {
        exited: true,
        exitcode: 0,
        "out-data": JSON.stringify({
          contract: this.c.release.bootstrapContract,
          updateFlake: this.c.release.updateFlake,
          interface: "management0",
          upgradeOperation: "boot",
          automaticReboot: false,
          timerEnabled: false,
          keyFingerprint: this.badReadback ? "wrong" : "SHA256:" +
            crypto.createHash("sha256").update(
              Buffer.from(key.split(" ")[1], "base64"),
            ).digest("base64").replace(/=+$/, ""),
          hostKey: key,
          hostFingerprint: "SHA256:" +
            crypto.createHash("sha256").update(
              Buffer.from(key.split(" ")[1], "base64"),
            ).digest("base64").replace(/=+$/, ""),
        }),
      };
    }
    throw new Error("Unexpected mock path " + path);
  }
}
async function diskFixture() {
  const file = await Deno.makeTempFile({ suffix: ".qcow2" });
  const { c, snapshot } = fixture(file);
  await Deno.writeTextFile(file, JSON.stringify("disk"));
  return { file, c, snapshot };
}
Deno.test("TLS missing/default/disabled/invalid CA refused before runner; secure auth config 0600, no argv secret", async () => {
  const { c } = fixture();
  for (
    const change of [{ skipTlsVerify: true }, { skipTlsVerify: undefined }, {
      caCert: "broken",
    }, { apiUrl: "http://pve.example.invalid" }]
  ) {
    a.throws(
      () => validateConnection({ ...c.connection, ...change }),
      /verified-TLS/,
    );
  }
  let calls = 0;
  const api = new Api(c.connection, async (args) => {
    calls++;
    a.ok(!args.join(" ").includes(c.connection.tokenSecret));
    a.ok(!args.includes("-k"));
    const path = args[args.indexOf("--config") + 1];
    a.equal((await Deno.stat(path)).mode! & 0o777, 0o600);
    a.ok((await Deno.readTextFile(path)).includes(c.connection.tokenSecret));
    return { success: true, stdout: enc([]) };
  });
  await api.request("GET", "/cluster/sdn/vnets");
  a.equal(calls, 1);
});
Deno.test("real transport task state machine: success, canceled, timeout, sanitized error", async () => {
  const { c } = fixture();
  let states = [{ status: "running" }, { status: "stopped", exitstatus: "OK" }];
  const api = new Api(
    c.connection,
    async () => ({ success: true, stdout: enc(states.shift()) }),
    async () => {},
  );
  await api.task("UPID:node:ok");
  states = [{ status: "stopped", exitstatus: "CANCELED" }];
  await a.rejects(() => api.task("UPID:node:bad"), /failed or canceled/);
  const timeout = new Api(
    c.connection,
    async () => ({ success: true, stdout: enc({ status: "running" }) }),
    async () => {},
  );
  await a.rejects(() => timeout.task("UPID:node:wait", 2), /timeout/);
  const broken = new Api(c.connection, async () => {
    throw new Error(c.connection.tokenSecret);
  });
  await a.rejects(
    () => broken.request("GET", "/x"),
    (e) => !String(e).includes(c.connection.tokenSecret),
  );
});
Deno.test("network revision/policy/approval and key injection fail without writes", async () => {
  const { c, snapshot } = fixture();
  for (
    const mutate of [
      (x: any) => x.network.approval.revision = "0".repeat(64),
      (x: any) => x.publicKey += "; touch /tmp/owned",
      (x: any) => x.release.buildRecord.updateFlake = "wrong",
    ]
  ) {
    const x = structuredClone(c);
    mutate(x);
    a.throws(() => settings(x));
  }
  const m = new Mock(c, {
    ...snapshot,
    zone: { ...snapshot.zone, dhcp: "wrong" },
  });
  await a.rejects(() => new Installer(c, m).install(), /SDN/);
  a.equal(m.writes.length, 0);
});
Deno.test("functional mocked create/resize/start/key/readiness then exact rerun without lifecycle writes", async () => {
  const { file, c, snapshot } = await diskFixture();
  try {
    const m = new Mock(c, snapshot);
    const i = new Installer(c, m, async () => {}, m);
    const out = await i.install();
    a.equal(out.osDiskGiB, 8);
    a.ok(m.writes.includes("/nodes/node/qemu"));
    m.writes = [];
    await new Installer(c, m, async () => {}, m).install();
    a.ok(m.writes.every((p) => p.includes("/agent/")));
    a.ok(!m.writes.some((p) => /delete|destroy|reboot/.test(p)));
  } finally {
    await Deno.remove(file);
  }
});
Deno.test("checksum same filename changed; existing staging never reused", async () => {
  const { file, c, snapshot } = await diskFixture();
  try {
    const m = new Mock(c, snapshot);
    const i = new Installer(c, m);
    await i.stage();
    m.writes = [];
    await a.rejects(() => i.stage(), /Existing staged/);
    a.equal(m.writes.length, 0);
    await Deno.writeTextFile(file, "changed");
    await a.rejects(() => i.stage(), /checksum/);
    a.equal(m.writes.length, 0);
  } finally {
    await Deno.remove(file);
  }
});
Deno.test("VM owner mismatch / partial disk / extra NIC stop without writes or delete", async () => {
  const { file, c, snapshot } = await diskFixture();
  try {
    for (
      const extra of [{ description: "foreign" }, {
        virtio0: "local:vm-123-disk-0,size=4G",
      }, { net1: "virtio,bridge=vmbr0" }]
    ) {
      const m = new Mock(c, snapshot);
      const i = new Installer(c, m);
      m.vm = {
        ...i.desired(),
        net0: "virtio=AA:BB:CC:DD:EE:FF,bridge=isolated,firewall=1",
        virtio0: "local:vm-123-disk-0,size=8G",
        ...extra,
      };
      await a.rejects(() => i.install());
      a.equal(m.writes.length, 0);
    }
  } finally {
    await Deno.remove(file);
  }
});
Deno.test("canceled upload, agent timeout, and key readback failure retain state; never delete", async () => {
  const { file, c, snapshot } = await diskFixture();
  try {
    for (const mode of ["task", "agent", "key"]) {
      const m = new Mock(c, snapshot);
      if (mode === "task") m.failTask = true;
      if (mode === "agent") m.ready = false;
      if (mode === "key") m.badReadback = true;
      await a.rejects(() => new Installer(c, m, async () => {}, m).install());
      a.ok(!m.writes.some((p) => /delete|destroy|reboot/.test(p)));
    }
  } finally {
    await Deno.remove(file);
  }
});
Deno.test("saved actual receipt: Astra hardware substitutions rejected with NO later mutations", async () => {
  const { file, c, snapshot } = await diskFixture();
  try {
    const m = new Mock(c, snapshot);
    await new Installer(c, m, async () => {}, m).install();
    const good = structuredClone(m.vm), receipt = structuredClone(m.saved);
    for (
      const extra of [
        { virtio0: "local:vm-123-disk-99,size=8G" },
        { usb0: "host=1234:5678" },
        { sockets: 8 },
        { virtio0: "local:vm-123-disk-0,size=8G,ro=1" },
        { virtio0: "local:vm-123-disk-0,size=8G,size=8G" },
        { virtio0: "local:vm-123-disk-0,size=8G,cache=unsafe" },
        {
          net0:
            "virtio=AA:BB:CC:DD:EE:FF,bridge=isolated,firewall=1,firewall=1",
        },
        ...[
          "hostpci0",
          "serial0",
          "parallel0",
          "audio0",
          "virtiofs0",
          "rng0",
          "net1",
          "virtio1",
          "ide2",
          "efidisk0",
          "tpmstate0",
          "args",
          "bootdisk",
        ].map((k) => ({ [k]: "unexpected" })),
        { boot: "order=net0;virtio0" },
      ]
    ) {
      m.vm = { ...good, ...extra };
      m.saved = structuredClone(receipt);
      m.writes = [];
      await a.rejects(() => new Installer(c, m, async () => {}, m).install());
      a.deepEqual(m.writes, []);
    }
    m.vm = good;
    for (
      const saved of [
        null,
        { ...receipt, root: "local:vm-123-disk-99" },
        { ...receipt, mac: "00:11:22:33:44:55" },
        { ...receipt, node: "other" },
        { ...receipt, unexpected: true },
        { ...receipt, release: "0".repeat(64) },
      ]
    ) {
      m.saved = saved;
      m.writes = [];
      await a.rejects(() => new Installer(c, m, async () => {}, m).install());
      a.deepEqual(m.writes, []);
    }
    m.saved = receipt;
    m.vm = {
      ...good,
      acpi: 1,
      kvm: 1,
      tablet: 1,
      scsihw: "lsi",
      cpuunits: 100,
      vmgenid: c.owner,
      smbios1: `uuid=${c.owner}`,
      meta: "creation-qemu=9.2.0,ctime=1797000000",
      net0: "firewall=1,virtio=AA:BB:CC:DD:EE:FF,bridge=isolated",
      virtio0: "size=8G,file=local:vm-123-disk-0",
    };
    m.writes = [];
    await new Installer(c, m, async () => {}, m).install();
    a.ok(m.writes.every((p) => p.includes("/agent/")));
  } finally {
    await Deno.remove(file);
  }
});
Deno.test("receipt failure retains uncertain VM; intent prevents automatic retry even if VM disappears", async () => {
  const { file, c, snapshot } = await diskFixture();
  try {
    const m = new Mock(c, snapshot);
    m.failReceipt = true;
    await a.rejects(
      () => new Installer(c, m, async () => {}, m).install(),
      /receipt disk failure/,
    );
    a.ok(m.vm);
    a.equal(m.saved.phase, "creating");
    a.ok(!m.writes.some((p) => /resize|start|agent/.test(p)));
    for (const vm of [m.vm, undefined]) {
      m.vm = vm;
      m.writes = [];
      await a.rejects(
        () => new Installer(c, m, async () => {}, m).install(),
        /manual reconciliation/,
      );
      a.deepEqual(m.writes, []);
    }
  } finally {
    await Deno.remove(file);
  }
});
Deno.test("exact effective ACL presence: zero, boolean and inherited accepted; absent/malformed no writes", async () => {
  const { c, snapshot } = fixture();
  for (const flag of [0, 1, false, true]) {
    const m = new Mock(c, snapshot);
    m.aclValue = flag;
    // Effective exact-path response is the same whether assigned here or inherited.
    await new Installer(c, m).network();
    a.deepEqual(m.writes, []);
  }
  for (
    const shape of [
      [],
      null,
      { "/vms/123": [] },
      { "/vms/123": { "VM.Allocate": "0" } },
      { "/vms/123": { "VM.Allocate": 2 } },
      {},
    ]
  ) {
    const m = new Mock(c, snapshot);
    m.aclShape = shape;
    await a.rejects(() => new Installer(c, m).install(), /ACL/);
    a.deepEqual(m.writes, []);
  }
  const m = new Mock(c, snapshot);
  m.aclMissing = true;
  await a.rejects(() => new Installer(c, m).install(), /ACL/);
  a.deepEqual(m.writes, []);
});
Deno.test("creation readback substitution and null resize never reach start or guest", async () => {
  const { file, c, snapshot } = await diskFixture();
  try {
    for (const mode of ["substitute", "null-resize", "lost-receipt"]) {
      const m = new Mock(c, snapshot);
      const request = m.request.bind(m), write = m.write.bind(m);
      let configs = 0;
      m.request = async (method, path, fields, upload) => {
        const result = await request(method, path, fields, upload);
        if (
          path.endsWith("/config") && ++configs === 2 && mode === "substitute"
        ) {
          m.vm.virtio0 = "local:vm-123-disk-99,size=4G";
          // The storage listing also corroborates the replacement, as in Astra's repro.
          return structuredClone(m.vm);
        }
        if (path.endsWith("/resize") && mode === "null-resize") return null;
        return structuredClone(result);
      };
      if (mode === "substitute") {
        const wrapped = m.request.bind(m);
        m.request = async (method, path, fields, upload) =>
          path.includes("/content?vmid=")
            ? [{ volid: m.vm.virtio0.split(",")[0], size: 4 * 1024 ** 3 }]
            : await wrapped(method, path, fields, upload);
      }
      m.write = async (v) => {
        if (!(mode === "lost-receipt" && v.phase === "bound")) await write(v);
      };
      await a.rejects(() => new Installer(c, m, async () => {}, m).install());
      a.ok(!m.writes.some((p) => /start|agent|delete/.test(p)));
      if (mode !== "null-resize") a.ok(!m.writes.some((p) => /resize/.test(p)));
    }
  } finally {
    await Deno.remove(file);
  }
});
Deno.test("strict global config rejects arbitrary commands/secrets in method plan", () => {
  const { c } = fixture();
  a.equal(Config.safeParse({ ...c, shell: "anything" }).success, false);
});
