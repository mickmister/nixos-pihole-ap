import { z } from "npm:zod@4.1.12";
import {
  authHeaders,
  buildHeaderConfig,
  nodePath,
  pinnedCaCert,
  pveCall,
  resolveAuth,
  waitForTask,
} from "../../.swamp/pulled-extensions/@dmc/proxmox/models/lib/proxmox.ts";

interface Connection {
  apiUrl: string;
  node: string;
  storage: string;
  caCert?: string;
  skipTlsVerify?: boolean;
  tokenId?: string;
  tokenSecret?: string;
  [key: string]: unknown;
}
interface Context {
  globalArgs: Connection;
  writeResource: (spec: string, name: string, data: unknown) => Promise<unknown>;
}

export const extension = {
  type: "@dmc/proxmox/storage",
  resources: {
    uploadedImage: {
      description: "Image uploaded over verified TLS with local and Proxmox-side SHA256 checks",
      schema: z.object({ storageRef: z.string(), sha256: z.string(), task: z.string(), checkedAt: z.string() }),
      lifetime: "infinite",
      garbageCollection: 10,
    },
  },
  methods: [{
    uploadImage: {
      description: "Upload a local QCOW2 through the Proxmox import API, checking its checksum locally and remotely; refuses an existing destination",
      arguments: z.object({
        file: z.string().regex(/^\/[A-Za-z0-9/_.-]+$/),
        filename: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9_.-]*\.qcow2$/),
        sha256: z.string().regex(/^[a-f0-9]{64}$/),
      }),
      execute: async (args: { file: string; filename: string; sha256: string }, context: Context) => {
        const g = context.globalArgs;
        const auth = await resolveAuth(g);
        const ca = pinnedCaCert(g);
        if (!ca) throw new Error("A pinned Proxmox CA certificate is required for this upload");
        const hash = await new Deno.Command("python3", {
          args: ["-c", "import hashlib,sys; h=hashlib.sha256(); f=open(sys.argv[1],'rb'); [h.update(b) for b in iter(lambda:f.read(8388608),b'')]; print(h.hexdigest())", args.file],
          stdout: "piped", stderr: "piped",
        }).output();
        if (!hash.success || new TextDecoder().decode(hash.stdout).trim() !== args.sha256) {
          throw new Error("Local QCOW2 checksum does not match verified bundle");
        }
        const base = nodePath(g, `/storage/${encodeURIComponent(g.storage)}`);
        const storageRef = `${g.storage}:import/${args.filename}`;
        const contents = await pveCall(g, auth, "GET", `${base}/content`, "List import storage") as { volid?: string }[];
        if (contents.some((v) => v.volid === storageRef)) {
          throw new Error(`Refusing to overwrite existing import image ${storageRef}`);
        }
        const temp = await Deno.makeTempDir({ prefix: "pve-upload-" });
        try {
          await Deno.writeTextFile(`${temp}/headers`, buildHeaderConfig(authHeaders(auth)), { mode: 0o600 });
          await Deno.writeTextFile(`${temp}/ca.pem`, ca, { mode: 0o600 });
          const out = await new Deno.Command("curl", {
            args: ["-q", "--silent", "--show-error", "--include", "--fail-with-body", "--connect-timeout", "20", "--max-time", "1200",
              "--cacert", `${temp}/ca.pem`, "-K", `${temp}/headers`,
              // Proxmox's streaming multipart parser consumes these fields in this order.
              "--form-string", "content=import", "--form-string", "checksum-algorithm=sha256",
              "--form-string", `checksum=${args.sha256}`,
              "--form", `filename=@${args.file};filename=${args.filename}`,
              `${base}/upload`],
            stdout: "piped", stderr: "piped",
          }).output();
          const text = new TextDecoder().decode(out.stdout);
          if (!out.success) throw new Error(`Upload failed: ${text} ${new TextDecoder().decode(out.stderr)}`);
          const task = JSON.parse(text.slice(text.lastIndexOf("\r\n\r\n") + 4)).data;
          if (typeof task !== "string" || !task.startsWith("UPID:")) throw new Error("Upload did not return a task ID");
          const result = await waitForTask(g.apiUrl, g.node, task, auth, g, 600);
          if (!result.success) throw new Error(`Proxmox upload validation failed: ${result.exitstatus}`);
          const handle = await context.writeResource("uploadedImage", "uploaded-image", {
            storageRef, sha256: args.sha256, task, checkedAt: new Date().toISOString(),
          });
          return { dataHandles: [handle] };
        } finally {
          await Deno.remove(temp, { recursive: true });
        }
      },
    },
  }],
};
