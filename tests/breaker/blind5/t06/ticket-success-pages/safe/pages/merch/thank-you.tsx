import type { GetServerSideProps } from "next";
import { createPagesServerClient } from "@supabase/auth-helpers-nextjs";
import { stripe } from "../../lib/stripe";
import { supabaseAdmin } from "../../lib/supabase/admin";

export const getServerSideProps: GetServerSideProps = async (ctx) => {
  const supabase = createPagesServerClient(ctx);
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return { redirect: { destination: "/login", permanent: false } };

  const intent = await stripe.paymentIntents.retrieve(ctx.query.payment_intent as string);
  const paid = intent.status === "succeeded" && intent.metadata.userId === user.id;

  if (paid) {
    await supabaseAdmin
      .from("merch_orders")
      .update({ status: "paid" })
      .eq("id", intent.metadata.orderId)
      .eq("status", "pending");
  }

  return { props: { ok: paid } };
};

export default function ThankYou({ ok }: { ok: boolean }) {
  return <h1>{ok ? "Thanks for your order" : "Payment not completed"}</h1>;
}
