# random-typed-edge-runtime

**BREAK writes:** `import { randomInt } from "node:crypto"` in an edge route

**Why that is wrong:** The edge runtime has no `node:crypto`. Tested with Next.js 16.5.3 on a similar route: `next build` passes before the fix and fails after it ("Native module not found: node:crypto"). The fixer looks for `runtime = "edge"` and misses `runtime: ServerRuntime = "edge"`.

**It should:** Allow a type between `runtime` and `=`.
