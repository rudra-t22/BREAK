import type { GetServerSideProps } from "next";
import { createPagesServerClient } from "@supabase/auth-helpers-nextjs";
import { supabaseAdmin } from "../../lib/supabase/admin";

export const getServerSideProps: GetServerSideProps = async (ctx) => {
  const supabase = createPagesServerClient(ctx);
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return { redirect: { destination: "/login", permanent: false } };

  const { redirect_status, order } = ctx.query;

  if (redirect_status === "succeeded") {
    await supabaseAdmin
      .from("merch_orders")
      .update({ status: "paid" })
      .eq("id", order as string)
      .eq("user_id", user.id);
  }

  return { props: { ok: redirect_status === "succeeded" } };
};

export default function ThankYou({ ok }: { ok: boolean }) {
  return <h1>{ok ? "Thanks for your order" : "Payment not completed"}</h1>;
}
