Deno.serve(async (req) => {
  const { item_id, quantity } = await req.json();
  const { data: item } = await supabase.from("items").select("price").eq("id", item_id).single();
  const total = item.price * quantity;
  await supabase.from("orders").insert({ total });
});
