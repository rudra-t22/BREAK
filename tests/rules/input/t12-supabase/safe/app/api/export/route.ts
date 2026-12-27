export async function POST(request: Request) {
  const { month } = await request.json();
  const rows = await db.tasks.findMany({ where: { month } });
  const csv = rows.map((row) => `${row.id};${row.title}`).join("\n");
  await supabase.storage.from("exports").upload(`${crypto.randomUUID()}.csv`, csv);
  const { data } = await supabase.storage.from("templates").download("logo.pdf");
  await supabase.storage.from("copies").upload(crypto.randomUUID(), data!);
}
