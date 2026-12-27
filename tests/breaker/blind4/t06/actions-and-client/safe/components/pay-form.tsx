"use client";

import { PaymentElement, useElements, useStripe } from "@stripe/react-stripe-js";
import { createBrowserClient } from "@supabase/ssr";
import { useState } from "react";

const supabase = createBrowserClient(
  process.env.NEXT_PUBLIC_SUPABASE_URL!,
  process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!,
);

export function PayForm({ invoiceId }: { invoiceId: string }) {
  const stripe = useStripe();
  const elements = useElements();
  const [message, setMessage] = useState("");

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!stripe || !elements) return;
    const { error, paymentIntent } = await stripe.confirmPayment({
      elements,
      redirect: "if_required",
    });
    if (error) {
      setMessage(error.message ?? "Payment failed");
      return;
    }
    if (paymentIntent.status === "succeeded") {
      const { data } = await supabase.from("invoices").select("state").eq("id", invoiceId).single();
      setMessage(data?.state === "paid" ? "Paid!" : "Processing your payment...");
    }
  }

  return (
    <form onSubmit={onSubmit}>
      <PaymentElement />
      <button type="submit">Pay</button>
      <p>{message}</p>
    </form>
  );
}
