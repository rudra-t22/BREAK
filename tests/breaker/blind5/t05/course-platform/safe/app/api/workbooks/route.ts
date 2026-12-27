import { NextResponse } from "next/server";
import { createClient } from "@/lib/supabase/server";
import { toCopies } from "@/lib/copies";

export async function POST(request: Request) {
  const supabase = createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return new NextResponse(null, { status: 401 });

  const order = await request.json();
  const copies = toCopies(order.copies);
  if (copies === null) return new NextResponse(null, { status: 400 });

  const { data: book } = await supabase.from("workbooks").select("id, price").eq("id", order.bookId).single();
  if (!book) return new NextResponse(null, { status: 404 });

  await supabase.from("workbook_orders").insert([
    { student_id: user.id, book_id: book.id, copies, amount: book.price * copies },
  ]);
  return NextResponse.json({ ok: true });
}
