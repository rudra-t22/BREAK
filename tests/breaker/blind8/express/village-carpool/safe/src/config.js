const need = (name) => {
  const value = process.env[name];
  if (!value) throw new Error(`Missing environment variable ${name}`);
  return value;
};

export const config = {
  mongoUrl: need("MONGO_URL"),
  jwtSecret: need("JWT_SECRET"),
  smtpUrl: need("SMTP_URL"),
  webOrigin: process.env.WEB_ORIGIN || "http://localhost:5173",
  port: Number(process.env.PORT) || 4000,
};
