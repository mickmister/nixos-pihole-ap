/** Real curl construction exercised without a network connection. */
import { strict as a } from "node:assert";
import { Api } from "../extensions/behaviors/fireactions/transport.ts";
Deno.test("multipart checksum and repeated guest argv; errors sanitized; temp removed", async () => {
  const c = {
    apiUrl: "https://example.invalid:8006",
    node: "node",
    skipTlsVerify: false,
    tokenId: "test@pve!test",
    tokenSecret: "DO-NOT-LEAK",
  };
  let auth = "";
  const api = new Api(c, async (args) => {
    auth = args[args.indexOf("--config") + 1];
    a.equal((await Deno.stat(auth)).mode! & 0o777, 0o600);
    a.ok(!args.join(" ").includes(c.tokenSecret));
    if (args.includes("--form")) {
      a.ok(args.includes("content=import"));
      a.ok(args.includes("checksum-algorithm=sha256"));
      a.ok(args.includes("checksum=" + "a".repeat(64)));
      a.ok(args.includes("filename=@/tmp/release.qcow2;filename=exact.qcow2"));
    } else {
      a.ok(
        args.includes(
          "command=/run/current-system/sw/bin/fireactions-commission",
        ),
      );
      a.ok(args.includes("command=install"));
      a.ok(!args.some((x) => x.startsWith("command=[")));
    }
    return {
      success: true,
      stdout: new TextEncoder().encode('{"data":"UPID:node:example"}'),
    };
  });
  await api.request("POST", "/nodes/node/storage/local/upload", undefined, {
    file: "/tmp/release.qcow2",
    filename: "exact.qcow2",
    sha256: "a".repeat(64),
  });
  await a.rejects(() => Deno.stat(auth), Deno.errors.NotFound);
  await api.request("POST", "/nodes/node/qemu/123/agent/exec", {
    command: [
      "/run/current-system/sw/bin/fireactions-commission",
      "install",
      "ssh-ed25519 PUBLIC",
    ],
  });
});
