import fs from 'node:fs'
import path from 'node:path'
import type { ScenarioManifest } from './types.js'

export class ScenarioRegistry {
  private readonly scenarios = new Map<string, ScenarioManifest>()

  constructor(private readonly dir: string) {
    this.reload()
  }

  reload(): void {
    this.scenarios.clear()
    if (!fs.existsSync(this.dir)) return

    for (const file of fs.readdirSync(this.dir)) {
      if (!file.endsWith('.json') || file.startsWith('.')) continue
      const fullPath = path.join(this.dir, file)
      const parsed = JSON.parse(fs.readFileSync(fullPath, 'utf8')) as ScenarioManifest
      if (!parsed.id || !parsed.title || !Array.isArray(parsed.checkpoints)) {
        throw new Error(`Invalid scenario manifest: ${file}`)
      }
      this.scenarios.set(parsed.id, parsed)
    }
  }

  list(): ScenarioManifest[] {
    return Array.from(this.scenarios.values())
  }

  get(id: string): ScenarioManifest | undefined {
    return this.scenarios.get(id)
  }
}
