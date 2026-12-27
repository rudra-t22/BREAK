import { NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";
import { requireUser } from "@/lib/auth";

const DESIGNS: Record<string, number> = { birthday: 2500, holiday: 5000, thanks: 1000 };

export async function POST(req: Request) {
  const user = await requireUser();
  const form = await req.formData();
  const design = String(form.get("design"));
  if (!(design in DESIGNS)) return new NextResponse("Unknown design", { status: 400 });

  const copies = Number(form.get("copies") || 1);
  if (!Number.isInteger(copies) || copies < 1) return new NextResponse("Bad quantity", { status: 400 });

  await prisma.giftCardOrder.create({
    data: { buyerId: user.id, design, copies, totalCents: DESIGNS[design] * copies, status: "AWAITING_PAYMENT" },
  });
  return NextResponse.redirect(new URL("/gift-cards/thanks", req.url), 303);
}
