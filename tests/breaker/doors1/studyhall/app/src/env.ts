export const env = {
  supabaseUrl: process.env.SUPABASE_URL ?? "https://studyhall.supabase.example.com",
  serviceKey: process.env.SUPABASE_SERVICE_ROLE_KEY ?? "FAKE-not-a-key",
  guestMode: process.env.GUEST_MODE === "true",
  cronToken: process.env.CRON_TOKEN ?? "FAKE-cron-not-a-key",
  port: Number(process.env.PORT ?? 8080),
};
