"use client";

import { useState } from "react";
import { CardElement, useElements, useStripe } from "@stripe/react-stripe-js";
import { finalizeBooking } from "@/app/actions/finalize";

export function PayForm({ bookingId, clientSecret }: { bookingId: string; clientSecret: string }) {
  const stripe = useStripe();
  const elements = useElements();
  const [message, setMessage] = useState("");

  async function pay(e: React.FormEvent) {
    e.preventDefault();
    if (!stripe || !elements) return;

    const { error, paymentIntent } = await stripe.confirmCardPayment(clientSecret, {
      payment_method: { card: elements.getElement(CardElement)! },
    });
    if (error) return setMessage(error.message ?? "Payment failed");

    if (paymentIntent.status === "succeeded") {
      await finalizeBooking(bookingId, paymentIntent.id);
      setMessage("Court booked!");
    }
  }

  return (
    <form onSubmit={pay}>
      <CardElement />
      <button type="submit">Pay</button>
      <p>{message}</p>
    </form>
  );
}
