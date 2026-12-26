const REQUIRED = ["STRIPE_SECRET_KEY", "SUPABASE_SERVICE_ROLE_KEY"];

/** Which server settings are present. Returns names only, never the values. */
export function configStatus(env: Record<string, string | undefined>) {
  return REQUIRED.map((name) => ({ name, set: Boolean(env[name]) }));
}
