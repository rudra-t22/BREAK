serve(async (req) => {
  const { code } = await req.json();
  const { data: v } = await admin.from("vouchers").select("*").eq("code", code).single();
  if (v.used) return new Response("no");
  await admin.from("vouchers").update({ used: true }).eq("id", v.id);
});
