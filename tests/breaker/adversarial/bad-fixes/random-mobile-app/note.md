# random-mobile-app

**BREAK writes:** `import { randomInt } from "node:crypto"` in a React Native app

**Why that is wrong:** React Native has no `node:crypto`, so the mobile app no longer builds. The fixer accepts the repo because one of its package.json files has `next`. Not tested with Expo, which is not installed here.

**It should:** Use the nearest package.json above the file, and offer no fix if it doesn't have `next`.
