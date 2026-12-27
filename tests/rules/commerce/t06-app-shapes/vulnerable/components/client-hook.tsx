"use client";
export default function P({ id }) {
  return <PayPalButtons onApprove={async (d, a) => {
    await a.order.capture();
    await supabase.from("orders").update({ status: "paid" }).eq("id", id);
  }} />;
}
