import { behavior, Config, inspect, Release, verifyDisk } from "./appliance.ts";

function assert(value: unknown, message = "assertion failed"): asserts value {
  if (!value) throw new Error(message);
}
async function rejects(fn: () => unknown, expected?: string) {
  try {
    await fn();
  } catch (error) {
    if (expected) assert(String(error).includes(expected));
    return;
  }
  throw new Error("expected rejection");
}
const fixture = JSON.parse(
  await Deno.readTextFile(new URL("./examples/config.json", import.meta.url)),
);
Deno.test("strict nonsecret config; no home bridge, implicit sizing or mutable release identity", () => {
  assert(Config.safeParse(fixture).success);
  assert(
    !Config.safeParse({ ...fixture, tokenSecret: "do-not-persist" }).success,
  );
  assert(!Config.safeParse({ ...fixture, memoryMiB: undefined }).success);
  assert(
    !Config.safeParse({
      ...fixture,
      network: { ...fixture.network, bridge: "vmbr0" },
    }).success,
  );
  assert(
    !Release.safeParse({ ...fixture.release, sourceRevision: "latest" })
      .success,
  );
});
Deno.test("disk verification checks bytes each invocation, not filename", async () => {
  const path = await Deno.makeTempFile();
  try {
    await Deno.writeTextFile(path, "abc");
    const release = {
      ...fixture.release,
      localDisk: path,
      sha256:
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    };
    assert(await verifyDisk(release) === release.sha256);
    await Deno.writeTextFile(path, "wrong disk");
    await rejects(() => verifyDisk(release), "checksum mismatch");
  } finally {
    await Deno.remove(path);
  }
});
Deno.test("dependency failure stops chain; failure payload not leaked or written", async () => {
  const calls: string[] = [];
  const writes: unknown[] = [];
  await rejects(() =>
    inspect({
      globalArgs: fixture,
      runModel: (o) => {
        calls.push(o.method);
        return Promise.resolve({
          ok: false,
          error: { message: "SECRET transport response" },
        });
      },
      writeResource: (...args) => {
        writes.push(args);
        return Promise.resolve({});
      },
    }), "Prerequisite clusterHealth failed");
  assert(calls.join() === "clusterHealth");
  assert(writes.length === 0);
});
Deno.test("inspection only calls declared read-only APIs in order, never lifecycle", async () => {
  const calls: string[] = [];
  await inspect({
    globalArgs: fixture,
    runModel: (o) => {
      calls.push(o.method);
      return Promise.resolve({ ok: true, resources: [] });
    },
    writeResource: () => {
      throw new Error("unexpected persistence");
    },
  });
  assert(calls.join() === "clusterHealth,permissions,listGuests");
});
Deno.test("release write conforms exactly; provisioning always blocks with no writes or calls", async () => {
  const context = {
    globalArgs: fixture,
    runModel: () => {
      throw new Error("unexpected API call");
    },
    writeResource: () => {
      throw new Error("unexpected persistence");
    },
  };
  await rejects(
    () => behavior.methods.requireProvisioningSupport.execute({}, context),
    "PROVISIONING_BLOCKED",
  );
  const file = await Deno.makeTempFile();
  try {
    await Deno.writeTextFile(file, "abc");
    let written: unknown;
    await behavior.methods.verifyRelease.execute({}, {
      ...context,
      globalArgs: {
        ...fixture,
        release: {
          ...fixture.release,
          localDisk: file,
          sha256:
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        },
      },
      writeResource: (spec, name, value) => {
        assert(spec === "release" && name === "verified-local-disk");
        written = behavior.resources.release.schema.parse(value);
        return Promise.resolve({ name });
      },
    });
    assert(
      Object.keys(written as object).sort().join() ===
        "assetId,sha256,sourceRevision",
    );
  } finally {
    await Deno.remove(file);
  }
});
