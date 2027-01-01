# `devicenet` (Unscoped Compatibility Alias)

Thin unscoped alias package that depends on the exact matching version of [`@fusionsync/devicenet`](../../README.md) and re-exports all three public entry points (`.`, `./builtins`, `./utilities`) for ESM, CommonJS (Node.js `>= 22.18.0`), and TypeScript declarations.

Prefer installing `@fusionsync/devicenet` directly for new projects:

```bash
npm install @fusionsync/devicenet
```

Or install the unscoped alias:

```bash
npm install devicenet
```

## Publishing Both Packages (Release Procedure)

Do **not** run `npm publish` directly from the source directory. Publish in strict order once the release commit is verified and approved by the repository owner:

1. **Keep versions in lockstep**: ensure `package.json` (`@fusionsync/devicenet`), `alias/devicenet/package.json` (`version` and `dependencies["@fusionsync/devicenet"]`), and the git tag `v<version>` all match identically.
2. **Build, pack, and verify `@fusionsync/devicenet` first**:
   ```bash
   npm ci
   npm run typecheck
   npm test
   npm run pack
   npm run verify:package
   ```
3. **Publish `@fusionsync/devicenet` to npm first**:
   ```bash
   npm publish ./release/fusionsync-devicenet-<version>.tgz \
     --ignore-scripts --access public --tag next --registry=https://registry.npmjs.org/
   ```
   Wait until `npm view @fusionsync/devicenet@<version> dist.integrity --registry=https://registry.npmjs.org/` succeeds.
4. **Pack and publish the `devicenet` alias package second**:
   ```bash
   (cd alias/devicenet && npm pack --ignore-scripts --pack-destination ../../release)
   npm publish ./release/devicenet-<version>.tgz \
     --ignore-scripts --access public --tag next --registry=https://registry.npmjs.org/
   ```
5. **Verify both packages on npm**:
   ```bash
   npm view @fusionsync/devicenet@<version> version dist.integrity --registry=https://registry.npmjs.org/
   npm view devicenet@<version> version dependencies --registry=https://registry.npmjs.org/
   ```
