import crypto from "crypto";

export function isFromLemonSqueezy(raw: string, header: string | string[] | undefined) {
  if (typeof header !== "string") return false;
  const digest = crypto
    .createHmac("sha256", process.env.LEMONSQUEEZY_WEBHOOK_SECRET!)
    .update(raw)
    .digest("hex");
  const a = Buffer.from(digest, "utf8");
  const b = Buffer.from(header, "utf8");
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
