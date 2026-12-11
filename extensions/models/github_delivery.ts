import { z } from "npm:zod@4.1.12";

const REPO = "mickmister/nixos-pihole-ap";
const SHA = "20212cccf80acb95f0636018c5737fd42568dd1a";
const RUN = 48523302995;
const ARTIFACT = 16398241225;

async function ghJson(endpoint: string): Promise<unknown> {
  const out = await new Deno.Command("gh", {
    args: ["api", endpoint],
    stdout: "piped",
    stderr: "piped",
  }).output();
  if (!out.success) {
    throw new Error(new TextDecoder().decode(out.stderr));
  }
  return JSON.parse(new TextDecoder().decode(out.stdout));
}

interface Context {
  readResource: (name: string) => Promise<Record<string, unknown> | null>;
  writeResource: (spec: string, name: string, data: unknown) => Promise<unknown>;
}

const VERIFY = String.raw`
import hashlib, json, pathlib, shutil, sys, tarfile, zipfile
root = pathlib.Path(sys.argv[1]).resolve()
expected_digest, expected_sha = sys.argv[2:4]
archive = root / 'delivery.zip'
def digest(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(8 * 1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()
def child(base, name):
    p = (base / name).resolve()
    if p == base or not p.is_relative_to(base):
        raise ValueError('Unsafe artifact path: ' + name)
    return p
assert digest(archive) == expected_digest.removeprefix('sha256:'), 'GitHub archive digest mismatch'
bundle = root / 'bundle'
bundle.mkdir(mode=0o700, exist_ok=True)
with zipfile.ZipFile(archive) as z:
    assert shutil.disk_usage(root).free > sum(i.file_size for i in z.infolist()) + 1024**3, 'Insufficient extraction space'
    for info in z.infolist():
        child(bundle, info.filename)
        assert (info.external_attr >> 16) & 0o170000 != 0o120000, 'Symlink in delivery ZIP'
    z.extractall(bundle)
checked = []
for line in (bundle / 'SHA256SUMS').read_text().splitlines():
    if not line.strip():
        continue
    wanted, name = line.split(maxsplit=1)
    name = name.lstrip('*')
    p = child(bundle, name)
    assert p.is_file() and digest(p) == wanted, 'Checksum mismatch: ' + name
    checked.append(name)
m = json.loads((bundle / 'manifest.json').read_text())
assert expected_sha in json.dumps(m['source']), 'Manifest source identity mismatch'
required = ['host.qcow2', 'system-closure.tar.gz', 'runtime-closure.tar.gz', 'source.tar.gz', 'source-manifest.json', 'guest-fixture.tar.gz', 'guest-development.tar.gz', 'guest-assistant.tar.gz', 'vmlinux', 'guest-kernel.config']
for name in required:
    assert name in checked, 'Required file not covered by SHA256SUMS: ' + name
for name, entry in m['artifacts'].items():
    p = child(bundle, name)
    assert p.stat().st_size == entry['bytes'], 'Size mismatch: ' + name
    assert digest(p) == entry['sha256'], 'Manifest hash mismatch: ' + name
source = bundle / 'source'
source.mkdir(mode=0o700, exist_ok=True)
with tarfile.open(bundle / 'source.tar.gz') as t:
    t.extractall(source, filter='data')
sm = json.loads((bundle / 'source-manifest.json').read_text())
for name, entry in sm['files'].items():
    p = child(source, name)
    assert p.stat().st_size == entry['bytes'] and digest(p) == entry['sha256'], 'Source mismatch: ' + name
print(json.dumps({'bundlePath': str(bundle), 'archiveDigest': expected_digest, 'source': m['source'], 'validation': m['validation'], 'artifacts': m['artifacts'], 'filesChecked': len(checked), 'sourceFilesChecked': len(sm['files'])}))
`;

export const extension = {
  type: "@webframp/github",
  resources: {
    verifiedDelivery: {
      description: "Downloaded handoff bundle with GitHub archive, artifact and source checksums verified",
      schema: z.object({ result: z.unknown(), checkedAt: z.string() }),
      lifetime: "infinite",
      garbageCollection: 10,
    },
    deliveryArtifact: {
      description: "Exact handoff artifact identity and current availability",
      schema: z.object({
        repository: z.string(),
        sourceSha: z.string(),
        runId: z.number(),
        artifactId: z.number(),
        artifact: z.unknown(),
        checkedAt: z.string(),
      }),
      lifetime: "infinite",
      garbageCollection: 10,
    },
  },
  methods: [{
    downloadDelivery: {
      description: "Download the previously inspected exact artifact and verify GitHub ZIP digest, SHA256SUMS, manifest and bundled source hashes",
      arguments: z.object({ destination: z.string().startsWith("/") }),
      execute: async (args: { destination: string }, context: Context) => {
        const inspected = await context.readResource("delivery-artifact");
        if (!inspected || inspected.sourceSha !== SHA || inspected.artifactId !== ARTIFACT) {
          throw new Error("Inspect the exact delivery artifact first");
        }
        const artifact = inspected.artifact as { digest: string; size_in_bytes: number };
        if (!/^sha256:[a-f0-9]{64}$/.test(artifact.digest)) throw new Error("Missing artifact digest");
        await Deno.mkdir(args.destination, { recursive: true, mode: 0o700 });
        const space = await new Deno.Command("python3", {
          args: ["-c", "import shutil,sys; assert shutil.disk_usage(sys.argv[1]).free > int(sys.argv[2])*4, 'Insufficient staging space'", args.destination, String(artifact.size_in_bytes)],
        }).output();
        if (!space.success) throw new Error(new TextDecoder().decode(space.stderr));
        const zipPath = `${args.destination}/delivery.zip`;
        try {
          await Deno.stat(zipPath);
        } catch (error) {
          if (!(error instanceof Deno.errors.NotFound)) throw error;
          const part = `${zipPath}.part`;
          const file = await Deno.open(part, { write: true, create: true, truncate: true, mode: 0o600 });
          const proc = new Deno.Command("gh", {
            args: ["api", `repos/${REPO}/actions/artifacts/${ARTIFACT}/zip`],
            stdout: "piped", stderr: "piped",
          }).spawn();
          const [status, stderr] = await Promise.all([
            proc.status,
            new Response(proc.stderr).text(),
            proc.stdout.pipeTo(file.writable),
          ]);
          if (!status.success) throw new Error(`Artifact download failed: ${stderr}`);
          await Deno.rename(part, zipPath);
        }
        const out = await new Deno.Command("python3", {
          args: ["-c", VERIFY, args.destination, artifact.digest, SHA],
          stdout: "piped", stderr: "piped",
        }).output();
        if (!out.success) throw new Error(new TextDecoder().decode(out.stderr));
        const result = JSON.parse(new TextDecoder().decode(out.stdout));
        const handle = await context.writeResource("verifiedDelivery", "verified-delivery", {
          result, checkedAt: new Date().toISOString(),
        });
        return { dataHandles: [handle] };
      },
    },
    inspectDeliveryArtifact: {
      description: "Verify exact successful handoff run and artifact identity before downloading the commissioning bundle",
      arguments: z.object({}),
      execute: async (_args: unknown, context: Context) => {
        const run = await ghJson(`repos/${REPO}/actions/runs/${RUN}`) as {
          head_sha: string; conclusion: string; status: string;
        };
        if (run.head_sha !== SHA || run.status !== "completed" || run.conclusion !== "success") {
          throw new Error("Handoff run does not match the expected successful source revision");
        }
        const artifact = await ghJson(`repos/${REPO}/actions/artifacts/${ARTIFACT}`) as {
          id: number; expired: boolean; workflow_run: { id: number; head_sha: string };
        };
        if (artifact.id !== ARTIFACT || artifact.expired || artifact.workflow_run.id !== RUN || artifact.workflow_run.head_sha !== SHA) {
          throw new Error("Handoff artifact is expired or does not belong to the expected run and source revision");
        }
        const handle = await context.writeResource("deliveryArtifact", "delivery-artifact", {
          repository: REPO, sourceSha: SHA, runId: RUN, artifactId: ARTIFACT,
          artifact, checkedAt: new Date().toISOString(),
        });
        return { dataHandles: [handle] };
      },
    },
  }],
};
