// proj-session-state — OpenCode 2.x plugin.
// Port of the OpenCode 1.x plugin (server.ts in the 1.x layout): same tool name,
// arguments, checks and messages. It imports nothing from OpenCode, so it loads
// without a plugin SDK package in node_modules.
import { appendFileSync, closeSync, openSync, readSync, statSync } from "node:fs"
import { basename, resolve } from "node:path"

// ---------------------------------------------------------------------------
// Worklog appends — the only basenames proj_append_worklog may write to.
// ---------------------------------------------------------------------------

const WORKLOG_BASENAMES = new Set([
  "subtask_worklog.md",
  "worklog.md",
  "investigation_log.md",
])

type Input = { path?: unknown; content?: unknown }

// Returns the message the tool reports. Never returns any part of the file.
export function appendWorklog(input: Input, directory: string): string {
  const path = typeof input.path === "string" ? input.path : ""
  const raw = typeof input.content === "string" ? input.content : ""
  if (raw.trim() === "") {
    return "Error: content is required"
  }
  if (!path.startsWith("/")) {
    return `Error: path must be absolute (got '${path}')`
  }

  const base = process.env.PROJ_HOME || directory
  const target = resolve(path)
  const tasksDir = resolve(base, "tasks")
  if (target !== tasksDir && !target.startsWith(tasksDir + "/")) {
    return `Error: '${path}' is not under ${tasksDir}/ — worklog appends are restricted to the task tree`
  }

  const name = basename(target)
  if (!WORKLOG_BASENAMES.has(name)) {
    return `Error: '${name}' is not an appendable worklog filename. Allowed: subtask_worklog.md, worklog.md, investigation_log.md`
  }

  // The caller's trailing newlines are stripped: the entry always ends with
  // exactly one newline and is separated from the existing content by exactly
  // one blank line at most.
  const content = raw.replace(/(?:\r?\n)+$/, "")

  // appendFileSync uses O_APPEND, so concurrent appends stay safe (a single
  // small write is effectively atomic). The 1-byte last-byte read below is
  // internal only: the tool never returns any part of the file's existing
  // content (review isolation).
  let separator = ""
  try {
    const size = statSync(target).size
    if (size > 0) {
      const fd = openSync(target, "r")
      try {
        const last = Buffer.alloc(1)
        readSync(fd, last, 0, 1, size - 1)
        if (last[0] !== 0x0a) separator = "\n"
      } finally {
        closeSync(fd)
      }
    }
  } catch {
    // Missing or unreadable file: treat as a fresh append — appendFileSync
    // below creates the file or surfaces the real fs error. Parent
    // directories are deliberately NOT created.
  }

  const payload = separator + content + "\n"
  try {
    appendFileSync(target, payload)
  } catch (err) {
    return `Error: cannot append to ${path}: ${(err as Error).message}`
  }
  return `Appended ${Buffer.byteLength(payload)} bytes to ${path}`
}

// OpenCode 2.x reports a subagent as finished when it goes idle, even while a
// background shell job it started is still running; that job's result is then
// lost (upstream issue #48826). Refusing background shell calls keeps every
// command's result inside the run that asked for it.
export const BACKGROUND_SHELL_REFUSAL =
  "Background shell commands are disabled in this project: run the command in the " +
  "foreground (background: false) with a timeout long enough for it. A background job " +
  "can outlive your run, and its result is then lost. For work that must outlive the " +
  "run (for example a submitted cluster job), record its ID and state in your log and " +
  "finish with 'DISPATCH STATUS: PENDING — …'."

export function refusesShellCall(tool: unknown, input: unknown, env = process.env): boolean {
  if (tool !== "shell" || env.PROJ_ALLOW_BACKGROUND_SHELL === "1") return false
  return typeof input === "object" && input !== null && (input as { background?: unknown }).background === true
}

export default {
  id: "proj-session-state",
  async setup(ctx: any) {
    const directory: string = ctx.location.directory
    await ctx.tool.hook("execute.before", (event: any) => {
      if (refusesShellCall(event.tool, event.input)) throw new Error(BACKGROUND_SHELL_REFUSAL)
    })
    await ctx.tool.transform((editor: any) => {
      editor.add({
        // proj_append_worklog — append-only writes to shared worklogs
        name: "proj_append_worklog",
        description:
          "Append an entry to a shared worklog WITHOUT reading the file — " +
          "the only permitted way for @reviewer/@censor to add one-line " +
          "verdicts and FRICTION-NOTEs to shared worklogs (per review " +
          "isolation, those agents must not read the worklogs they append " +
          "to).\n\n" +
          "Append-only: never overwrites or truncates the file and never " +
          "returns its content. `path` must be absolute, inside the tasks " +
          "tree (<PROJ_HOME>/tasks/, or <cwd>/tasks/ when PROJ_HOME is " +
          "unset), with one of the allowed basenames: subtask_worklog.md, " +
          "worklog.md, investigation_log.md.",
        input: {
          type: "object",
          properties: {
            path: {
              type: "string",
              description: "Absolute path of the worklog file to append to (must be under the tasks tree)",
            },
            content: {
              type: "string",
              description: "The entry to append (multi-line allowed, no trailing newline needed)",
            },
          },
          required: ["path", "content"],
          additionalProperties: false,
        },
        // A direct tool call, as in OpenCode 1.x, not a Code Mode catalog entry.
        options: { codemode: false },
        async execute(input: Input) {
          return { content: appendWorklog(input, directory) }
        },
      })
    })
  },
}
