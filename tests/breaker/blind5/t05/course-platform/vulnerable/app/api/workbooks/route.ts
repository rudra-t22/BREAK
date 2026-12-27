import { NextResponse } from "next/server";
import { createClient } from "@/lib/supabase/server";

export async function POST(request: Request) {
  const supabase = createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return new NextResponse(null, { status: 401 });

  const order = await request.json();
  const { data: book } = await supabase.from("workbooks").select("id, price").eq("id", order.bookId).single();
  if (!book) return new NextResponse(null, { status: 404 });

  await supabase.from("workbook_orders").insert([
    { student_id: user.id, book_id: book.id, copies: order.copies, amount: book.price * order.copies },
  ]);
  return NextResponse.json({ ok: true });
}
