export const env = {
  sessionSecret: new TextEncoder().encode(process.env.SESSION_SECRET ?? "FAKE-not-a-key-FAKE-not-a-key"),
  instrumentKey: process.env.INSTRUMENT_KEY ?? "FAKE-not-a-key",
  preview: (process.env.SCOPE_PREVIEW ?? "false") === "true",
};
