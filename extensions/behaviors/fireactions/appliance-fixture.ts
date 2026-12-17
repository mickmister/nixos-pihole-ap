// deno-lint-ignore-file no-explicit-any
import { digest } from "./appliance.ts";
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
      cidr: "192.0.2.0/24",
      "dhcp-range": [{
        "start-address": "192.0.2.20",
        "end-address": "192.0.2.40",
      }],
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
