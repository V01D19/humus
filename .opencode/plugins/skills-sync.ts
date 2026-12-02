import { execFile } from "node:child_process"
import { existsSync } from "node:fs"
import { dirname, relative, resolve, sep } from "node:path"
import { Plugin } from "@opencode/plugin"

const SOURCE_PREFIX = `skills${sep}`
const SCRIPT = ["scripts", "skill_registry.py"]

function findRoot(start: string): string | undefined {
  let current = resolve(start)
  while (true) {
    if (existsSync(resolve(current, ...SCRIPT))) return current
    const parent = dirname(current)
    if (parent === current) return undefined
    current = parent
  }
}

function runSync(root: string): Promise<string> {
  return new Promise((done, fail) => {
    execFile("python3", [...SCRIPT, "sync"], { cwd: root }, (error, stdout) => {
      if (error) {
        fail(error)
        return
      }
      done(stdout)
    })
  })
}

/**
 * Mirror every edit under `skills/` to its runtime `.agents/skills/<id>/SKILL.md`.
 *
 * `skill_registry.py sync` is the single owner of the copy logic: it compares
 * bytes and writes only drifted files, so this hook is safe to run on every
 * edit and can never churn unchanged runtime copies.
 */
export default Plugin.define({
  id: "hunting.skills-sync",
  setup(ctx) {
    const controller = new AbortController()
    const root = findRoot(ctx.location.directory)
    if (!root) {
      console.warn("[skills-sync] could not find scripts/skill_registry.py")
      return
    }

    void (async () => {
      try {
        for await (const event of ctx.event.subscribe({
          types: ["file.edited"],
          signal: controller.signal,
        })) {
          const file = event.data.file
          if (!file) continue
          const rel = relative(root, resolve(root, file))
          if (!rel.startsWith(SOURCE_PREFIX) || !rel.endsWith(".md")) continue
          try {
            const output = await runSync(root)
            if (output.trim() && !output.includes("already in sync")) {
              console.log(`[skills-sync] ${output.trim()}`)
            }
          } catch (error) {
            console.error("[skills-sync] sync failed:", error)
          }
        }
      } catch (error) {
        if (!controller.signal.aborted) {
          console.error("[skills-sync] event stream stopped:", error)
        }
      }
    })()

    return () => controller.abort()
  },
})
