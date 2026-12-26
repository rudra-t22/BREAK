"use client";

import { useEffect, useState } from "react";
import { loadStripe } from "@stripe/stripe-js";

export const stripePromise = loadStripe(process.env.NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY!);

export function Invoices({ customerId }: { customerId: string }) {
  const [invoices, setInvoices] = useState<{ id: string; total: number }[]>([]);

  useEffect(() => {
    fetch(`https://api.stripe.com/v1/invoices?customer=${customerId}`, {
      headers: { Authorization: `Bearer ${process.env.NEXT_PUBLIC_STRIPE_SECRET_KEY}` },
    })
      .then((res) => res.json())
      .then((json) => setInvoices(json.data));
  }, [customerId]);

  return (
    <ul>
      {invoices.map((invoice) => (
        <li key={invoice.id}>{invoice.total / 100}</li>
      ))}
    </ul>
  );
}
