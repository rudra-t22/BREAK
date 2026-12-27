import { NextResponse } from "next/server";
import { createClient } from "@/lib/supabase/server";

export async function POST(request: Request) {
  const supabase = await createClient();
  const { data } = await supabase.auth.getUser();
  const user = data.user;
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const file = (await request.formData()).get("contacts");
  if (!(file instanceof File) || file.size > 500_000) {
    return NextResponse.json({ error: "Please choose a CSV file of at most 500 KB" }, { status: 400 });
  }

  const rows = (await file.text()).split("\n").slice(1, 1001);
  const contacts = rows.map((row) => row.split(",")).map(([name, email]) => ({ user_id: user.id, name, email }));
  const { error } = await supabase.from("contacts").insert(contacts);
  return NextResponse.json({ imported: error ? 0 : contacts.length });
}
