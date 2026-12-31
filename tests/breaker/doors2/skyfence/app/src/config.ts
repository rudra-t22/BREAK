export const config = {
  port: Number(process.env.PORT ?? 4100),
  clerkSecret: process.env.CLERK_SECRET_KEY ?? "FAKE-not-a-key",
  airspaceSecret: process.env.AIRSPACE_FEED_SECRET ?? "FAKE-not-a-key",
  clerkHookSecret: process.env.CLERK_HOOK_SECRET ?? "FAKE-not-a-key",
};
