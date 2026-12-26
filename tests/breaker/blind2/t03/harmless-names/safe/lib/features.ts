export const features = {
  secretSanta: process.env.NEXT_PUBLIC_SECRET_SANTA_ENABLED === "true",
  minPasswordLength: Number(process.env.NEXT_PUBLIC_PASSWORD_MIN_LENGTH ?? 8),
  resetUrl: process.env.NEXT_PUBLIC_PASSWORD_RESET_URL ?? "/reset-password",
  tokenSymbol: process.env.NEXT_PUBLIC_TOKEN_SYMBOL ?? "ACME",
};
