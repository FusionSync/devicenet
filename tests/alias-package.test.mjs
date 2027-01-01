import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = fileURLToPath(new URL('../', import.meta.url))
const ALIAS_DIR = path.join(REPO_ROOT, 'alias', 'devicenet')

describe('unscoped devicenet alias package (@fusionsync/devicenet re-export)', () => {
  it('matches @fusionsync/devicenet version and works via ESM, CJS, and strict TypeScript', async () => {
    const mainPkg = JSON.parse(readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8'))
    const aliasPkg = JSON.parse(readFileSync(path.join(ALIAS_DIR, 'package.json'), 'utf8'))

    assert.equal(mainPkg.name, '@fusionsync/devicenet')
    assert.equal(aliasPkg.name, 'devicenet')
    assert.equal(aliasPkg.version, mainPkg.version)
    assert.equal(aliasPkg.dependencies['@fusionsync/devicenet'], mainPkg.version)

    const consumer = mkdtempSync(path.join(tmpdir(), 'devicenet-alias-test-'))
    try {
      const nm = path.join(consumer, 'node_modules')
      const scopeDir = path.join(nm, '@fusionsync')
      mkdirSync(scopeDir, { recursive: true })

      // Link built @fusionsync/devicenet and copy alias/devicenet as node_modules/devicenet
      symlinkSync(REPO_ROOT, path.join(scopeDir, 'devicenet'), 'dir')
      cpSync(ALIAS_DIR, path.join(nm, 'devicenet'), { recursive: true })

      writeFileSync(
        path.join(consumer, 'package.json'),
        JSON.stringify({ name: 'alias-consumer', private: true, type: 'module' }),
      )

      // 1. ESM import check (., ./builtins, ./utilities)
      const esmCheckPath = path.join(consumer, 'check-esm.mjs')
      writeFileSync(
        esmCheckPath,
        [
          "import assert from 'node:assert/strict'",
          "import * as scopedCore from '@fusionsync/devicenet'",
          "import * as aliasCore from 'devicenet'",
          "import * as scopedBuiltins from '@fusionsync/devicenet/builtins'",
          "import * as aliasBuiltins from 'devicenet/builtins'",
          "import * as scopedUtilities from '@fusionsync/devicenet/utilities'",
          "import * as aliasUtilities from 'devicenet/utilities'",
          "assert.equal(aliasCore.createDeviceNetwork, scopedCore.createDeviceNetwork)",
          "assert.equal(aliasCore.DNDerpTransportProvider, scopedCore.DNDerpTransportProvider)",
          "assert.equal(aliasCore.DNError, scopedCore.DNError)",
          "assert.equal(aliasBuiltins.DNTcpTransportProvider, scopedBuiltins.DNTcpTransportProvider)",
          "assert.equal(aliasBuiltins.DNWebRTCTransportProvider, scopedBuiltins.DNWebRTCTransportProvider)",
          "assert.equal(aliasUtilities.encodeDeviceQr, scopedUtilities.encodeDeviceQr)",
        ].join('\n') + '\n',
      )
      await import(pathToFileURL(esmCheckPath).href)

      // 2. CJS require check (., ./builtins, ./utilities)
      const consumerRequire = createRequire(path.join(consumer, 'check-cjs.cjs'))
      const cjsCore = consumerRequire('devicenet')
      const cjsBuiltins = consumerRequire('devicenet/builtins')
      const cjsUtilities = consumerRequire('devicenet/utilities')
      assert.equal(typeof cjsCore.createDeviceNetwork, 'function')
      assert.equal(typeof cjsCore.DNDerpTransportProvider, 'function')
      assert.equal(typeof cjsBuiltins.DNTcpTransportProvider, 'function')
      assert.equal(typeof cjsUtilities.encodeDeviceQr, 'function')

      // 3. TypeScript declaration check
      writeFileSync(
        path.join(consumer, 'check-types.ts'),
        [
          "import { createDeviceNetwork, DNDerpTransportProvider, type DNRuntime } from 'devicenet'",
          "import { DNFileIdentityStore, DNTcpTransportProvider } from 'devicenet/builtins'",
          "import { encodeDeviceQr, decodeDeviceQr } from 'devicenet/utilities'",
          'const rt: DNRuntime = createDeviceNetwork({ identityStore: new DNFileIdentityStore("id") })',
          'void [rt, DNDerpTransportProvider, DNTcpTransportProvider, encodeDeviceQr, decodeDeviceQr]',
        ].join('\n') + '\n',
      )
      execFileSync(
        process.execPath,
        [
          path.join(REPO_ROOT, 'node_modules/typescript/bin/tsc'),
          '--noEmit',
          '--strict',
          '--skipLibCheck',
          '--module',
          'NodeNext',
          '--moduleResolution',
          'NodeNext',
          '--target',
          'ES2022',
          'check-types.ts',
        ],
        { cwd: consumer, stdio: 'pipe' },
      )
    } finally {
      rmSync(consumer, { recursive: true, force: true })
    }
  })
})
