"use client";
export function R() {
  async function go(code) {
    const { data: c } = await supabase.from("coupons").select().eq("code", code).single();
    if (c.is_used) return;
    await supabase.from("coupons").update({ is_used: true }).eq("id", c.id);
  }
}
