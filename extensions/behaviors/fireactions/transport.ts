// deno-lint-ignore-file no-explicit-any
/** Private scoped transport. Never exported as a Swamp arbitrary-request method. */
import { z } from "npm:zod@4.1.12";
import { X509Certificate } from "node:crypto";
export const Connection = z.strictObject({
  apiUrl: z.string().url(),
  node: z.string().regex(/^[a-zA-Z0-9_-]+$/),
  skipTlsVerify: z.literal(false),
  caCert: z.string().optional(),
  tokenId: z.string().regex(/^[A-Za-z0-9_.@!+-]+$/),
  tokenSecret: z.string().min(1).refine((v) =>
    !["\r", "\n", "\0"].some((c) => v.includes(c)) && !v.includes("${{")
  ),
});
export type ConnectionInput = z.infer<typeof Connection>;
export function validateConnection(input: unknown): ConnectionInput {
  // Do not leak Zod input values (notably credentials) into errors.
  try {
    const c = Connection.parse(input);
    const u = new URL(c.apiUrl);
    if (
      u.protocol !== "https:" || u.username || u.password || u.search ||
      u.hash || !["", "/", "/api2/json"].includes(u.pathname)
    ) throw 0;
    if (c.caCert) new X509Certificate(c.caCert);
    return { ...c, apiUrl: u.origin + "/api2/json" };
  } catch {
    throw new Error(
      "Invalid verified-TLS connection; no network call permitted",
    );
  }
}
export type Run = (
  args: string[],
) => Promise<{ success: boolean; stdout: Uint8Array }>;
const run: Run = (args) =>
  new Deno.Command("curl", { args, stdout: "piped", stderr: "null" }).output();
export class Api {
  readonly c: ConnectionInput;
  constructor(
    c: unknown,
    private runner: Run = run,
    private sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms)),
  ) {
    this.c = validateConnection(c);
  }
  async request(
    method: string,
    path: string,
    fields?: Record<string, string | number | string[]>,
    upload?: { file: string; filename: string; sha256: string },
  ): Promise<any> {
    const dir = await Deno.makeTempDir({ prefix: "fireactions-api-" });
    try {
      const quote = (v: string) =>
        '"' + v.replaceAll("\\", "\\\\").replaceAll('"', '\\"') + '"';
      await Deno.writeTextFile(
        `${dir}/auth`,
        `header = ${
          quote(
            `Authorization: PVEAPIToken=${this.c.tokenId}=${this.c.tokenSecret}`,
          )
        }\n`,
        { mode: 0o600 },
      );
      const args = [
        "-q",
        "--silent",
        "--fail",
        "--proto",
        "=https",
        "--connect-timeout",
        "10",
        "--max-time",
        upload ? "1200" : "30",
        "--config",
        `${dir}/auth`,
        "--request",
        method,
      ];
      if (this.c.caCert) {
        await Deno.writeTextFile(`${dir}/ca`, this.c.caCert, { mode: 0o600 });
        args.push("--cacert", `${dir}/ca`);
      }
      if (upload) {
        args.push(
          "--form-string",
          "content=import",
          "--form-string",
          "checksum-algorithm=sha256",
          "--form-string",
          `checksum=${upload.sha256}`,
          "--form",
          `filename=@${upload.file};filename=${upload.filename}`,
        );
      } else if (fields) {
        for (const [k, v] of Object.entries(fields)) {
          for (const value of Array.isArray(v) ? v : [v]) {
            args.push("--data-urlencode", `${k}=${value}`);
          }
        }
      }
      args.push(this.c.apiUrl + path);
      const result = await this.runner(args);
      if (!result.success) throw 0;
      const body = JSON.parse(new TextDecoder().decode(result.stdout));
      if (!("data" in body)) throw 0;
      // Network index reports pending interfaces.new diff as response metadata,
      // NOT in data rows. Never lose this preservation guard on unwrap.
      if (/\/network(?:\?|$)/.test(path) && body.changes) throw 0;
      return body.data;
    } catch {
      throw new Error("Proxmox API request failed (details suppressed)");
    } finally {
      await Deno.remove(dir, { recursive: true });
    }
  }
  async task(upid: unknown, attempts = 120): Promise<void> {
    if (typeof upid !== "string" || !upid.startsWith(`UPID:${this.c.node}:`)) {
      throw new Error("Invalid task identity");
    }
    for (let i = 0; i < attempts; i++) {
      const s = await this.request(
        "GET",
        `/nodes/${this.c.node}/tasks/${encodeURIComponent(upid)}/status`,
      );
      if (s.status === "stopped") {
        if (s.exitstatus !== "OK") {
          throw new Error("Task failed or canceled; state retained");
        }
        return;
      }
      if (s.status !== "running") throw new Error("Uncertain task status");
      await this.sleep(1000);
    }
    throw new Error("Task timeout; state retained, no automatic cleanup");
  }
}
