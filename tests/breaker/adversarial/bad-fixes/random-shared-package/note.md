# random-shared-package

**BREAK writes:** `import { randomInt } from "node:crypto"` in a package that browser code also loads

**Why that is wrong:** `price.tsx` is a client component and imports `@acme/utils`, whose index re-exports `login-code.ts`. Tested with Next.js 16.5.3 on a copy with the same imports: `next build --webpack` fails after the fix and passes before it. With Turbopack the build passes here, because the browser code doesn't call the function.

The fixer matches imports by file name. `@acme/utils` gives `utils`, but the file is `packages/utils/src/index.ts`, whose folder is `src`.

**It should:** Follow workspace packages (the `name` in each package.json), or offer no fix in a package other than the Next.js app.
