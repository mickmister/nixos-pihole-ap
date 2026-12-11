import { z } from "npm:zod@4.1.12";

async function github(path: string): Promise<unknown> {
  const out = await new Deno.Command("gh", {
    args: ["api", path], stdout: "piped", stderr: "piped",
  }).output();
  if (!out.success) throw new Error(new TextDecoder().decode(out.stderr));
  return JSON.parse(new TextDecoder().decode(out.stdout));
}
interface Context {
  readResource: (name: string) => Promise<Record<string, unknown> | null>;
  writeResource: (spec: string, name: string, data: unknown) => Promise<unknown>;
}
const repository = z.string().regex(/^[\w.-]+\/[\w.-]+$/);
const key = (repo: string) => repo.replace("/", "--");

export const extension = {
  type: "@webframp/github",
  resources: {
    actionsResearch: {
      description: "Read-only GitHub Actions workflow catalog or bounded run/job history for capacity research",
      schema: z.object({ repository: z.string(), result: z.unknown(), checkedAt: z.string() }),
      lifetime: "infinite", garbageCollection: 10,
    },
    researchSnapshot: {
      description: "Commit-pinned repository tree or selected source documents for deployment research",
      schema: z.object({ repository: z.string(), sha: z.string(), result: z.unknown(), checkedAt: z.string() }),
      lifetime: "infinite", garbageCollection: 10,
    },
  },
  methods: [{
    researchWorkflowCatalog: {
      description: "List repository Actions workflows with IDs, paths and display names",
      arguments: z.object({ repository }),
      execute: async (args: { repository: string }, context: Context) => {
        const result = await github(`repos/${args.repository}/actions/workflows?per_page=100`);
        const handle = await context.writeResource("actionsResearch", "workflow-catalog", {
          repository: args.repository, result, checkedAt: new Date().toISOString(),
        });
        return { dataHandles: [handle] };
      },
    },
    researchWorkflowRuns: {
      description: "Read recent workflow runs and all jobs in their current attempts, including exact job/step start and completion times",
      arguments: z.object({ repository, workflowId: z.number().int().positive(), limit: z.number().int().min(1).max(30).default(15), page: z.number().int().min(1).max(10).default(1) }),
      execute: async (args: { repository: string; workflowId: number; limit: number; page: number }, context: Context) => {
        const page = await github(`repos/${args.repository}/actions/workflows/${args.workflowId}/runs?per_page=${args.limit}&page=${args.page}`) as { total_count: number; workflow_runs: Record<string, unknown>[] };
        const runs = [];
        for (const run of page.workflow_runs) {
          const jobs = [];
          for (let p = 1; p <= 5; p++) {
            const batch = await github(`repos/${args.repository}/actions/runs/${run.id}/attempts/${run.run_attempt}/jobs?per_page=100&page=${p}`) as { total_count: number; jobs: unknown[] };
            jobs.push(...batch.jobs);
            if (jobs.length >= batch.total_count) break;
            if (p === 5) throw new Error("Run has more than 500 jobs; narrow the inspection");
          }
          runs.push({
            id: run.id, name: run.name, display_title: run.display_title,
            html_url: run.html_url, head_sha: run.head_sha, head_branch: run.head_branch,
            run_attempt: run.run_attempt, status: run.status, conclusion: run.conclusion,
            created_at: run.created_at, run_started_at: run.run_started_at, updated_at: run.updated_at,
            jobs,
          });
        }
        const handle = await context.writeResource("actionsResearch", `workflow-${args.workflowId}-runs${args.page === 1 ? "" : `-page-${args.page}`}`, {
          repository: args.repository, result: { total_count: page.total_count, inspected_count: runs.length, runs },
          checkedAt: new Date().toISOString(),
        });
        return { dataHandles: [handle] };
      },
    },
    researchTree: {
      description: "Resolve a repository ref to an immutable commit and retrieve its complete tree",
      arguments: z.object({ repository, ref: z.string().default("HEAD") }),
      execute: async (args: { repository: string; ref: string }, context: Context) => {
        const commit = await github(`repos/${args.repository}/commits/${encodeURIComponent(args.ref)}`) as { sha: string };
        const tree = await github(`repos/${args.repository}/git/trees/${commit.sha}?recursive=1`) as { truncated?: boolean };
        if (tree.truncated) throw new Error("Repository tree is truncated; narrow the research scope");
        const handle = await context.writeResource("researchSnapshot", `tree-${key(args.repository)}`, {
          repository: args.repository, sha: commit.sha, result: tree, checkedAt: new Date().toISOString(),
        });
        return { dataHandles: [handle] };
      },
    },
    researchFiles: {
      description: "Read selected text files at the previously recorded repository commit without following branch changes",
      arguments: z.object({ repository, paths: z.array(z.string().min(1)).min(1).max(30), name: z.string().regex(/^[a-z0-9-]+$/) }),
      execute: async (args: { repository: string; paths: string[]; name: string }, context: Context) => {
        const snapshot = await context.readResource(`tree-${key(args.repository)}`);
        if (!snapshot || typeof snapshot.sha !== "string") throw new Error("Read the repository tree first");
        const result = await Promise.all(args.paths.map(async (path) => {
          const file = await github(`repos/${args.repository}/contents/${path.split("/").map(encodeURIComponent).join("/")}?ref=${snapshot.sha}`) as { encoding: string; content: string; size: number };
          if (file.encoding !== "base64" || file.size > 300000) throw new Error(`Unsupported or oversized text document: ${path}`);
          const text = new TextDecoder().decode(Uint8Array.from(atob(file.content.replace(/\s/g, "")), (c) => c.charCodeAt(0)));
          return { path, text };
        }));
        const handle = await context.writeResource("researchSnapshot", args.name, {
          repository: args.repository, sha: snapshot.sha, result, checkedAt: new Date().toISOString(),
        });
        return { dataHandles: [handle] };
      },
    },
  }],
};
