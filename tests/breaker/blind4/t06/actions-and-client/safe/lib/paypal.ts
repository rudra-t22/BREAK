const BASE = "https://api-m.paypal.com";

async function accessToken() {
  const auth = Buffer.from(
    `${process.env.PAYPAL_CLIENT_ID}:${process.env.PAYPAL_CLIENT_SECRET}`,
  ).toString("base64");
  const res = await fetch(`${BASE}/v1/oauth2/token`, {
    method: "POST",
    headers: { Authorization: `Basic ${auth}` },
    body: "grant_type=client_credentials",
  });
  return (await res.json()).access_token as string;
}

export async function getPayPalOrder(id: string) {
  const res = await fetch(`${BASE}/v2/checkout/orders/${encodeURIComponent(id)}`, {
    headers: { Authorization: `Bearer ${await accessToken()}` },
    cache: "no-store",
  });
  if (!res.ok) throw new Error("PayPal lookup failed");
  return res.json();
}
