import { mkdir, readFile, writeFile } from 'node:fs/promises'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = fileURLToPath(new URL('..', import.meta.url))
const fixture = join(root, 'test', 'fixtures', 'public-api.d.ts')
const entries = ['index.d.ts', 'domain-access.d.ts', 'anp-domain.d.ts', 'domain-consent.d.ts', 'provider.d.ts', 'provider-api.d.ts', 'types.d.ts', 'user-client.d.ts', 'protocol-client.d.ts', 'protocol-bootstrap.d.ts', 'registration-bootstrap.d.ts', 'target-policy.d.ts', 'management-driver.d.ts', 'pap-callback.d.ts', 'management-credentials.d.ts', 'authorization-types.d.ts', 'management-types.d.ts', 'publication-types.d.ts', 'publication-http.d.ts', 'management-remote.d.ts', 'remote.d.ts', 'client/index.d.ts']
entries.push('protocol-policy-types.d.ts', 'protocol-policy.d.ts', 'default-identity-types.d.ts', 'default-identity-settings.d.ts', 'configuration-tools.d.ts')
entries.push('mcp-signing-provider.d.ts')
const sections = []
for (const entry of entries) {
  const value = (await readFile(join(root, 'lib', entry), 'utf8'))
    .replace(/^\/\/# sourceMappingURL=.*$/gmu, '')
    .trimEnd()
  sections.push(`// ===== ${entry} =====\n${value}`)
}
const generated = `${sections.join('\n\n')}\n`

if (process.argv.includes('--update')) {
  await mkdir(dirname(fixture), { recursive: true })
  await writeFile(fixture, generated, 'utf8')
  process.exit(0)
}

let expected
try {
  expected = (await readFile(fixture, 'utf8')).replaceAll('\r\n', '\n')
} catch {
  throw new Error('public API fixture is missing; run npm run update:public')
}
if (generated !== expected) {
  throw new Error('public API changed; review the declarations and run npm run update:public')
}
