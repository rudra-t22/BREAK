export const config = {
  jwtSecret: process.env.JWT_SECRET ?? "FAKE-not-a-secret",
  databaseUrl: process.env.DATABASE_URL ?? "postgres://parcel:FAKE@localhost:5432/parcel",
  carrierKeys: (process.env.CARRIER_KEYS ?? "FAKE-carrier-not-a-key").split(","),
  labelSender: "dispatch@example.com",
  port: Number(process.env.PORT ?? 4000),
};
