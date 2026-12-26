"use client";

const STRIPE_KEY = "sk_live_FAKEfakeFAKE1234";
// const old = "sk_test_FAKEfakeFAKE1234";

export function Ask() {
  const headers = { Authorization: `Bearer sk-proj-FAKEfakeFAKE1234` };
  return <button onClick={() => fetch("/ask", { headers })}>{STRIPE_KEY.length}</button>;
}
