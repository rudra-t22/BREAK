import { requireUser } from "../lib/auth";
import { prisma } from "../lib/db";

const BOXES: Record<string, number> = { small: 1200, large: 2900 };

export async function POST(req: Request) {
  const { cart } = await req.json();
  const teas = await prisma.tea.findMany({ where: { id: { in: cart.map((c: any) => c.teaId) } } });
  const total = cart.reduce((sum: number, entry: any) => {
    const tea = teas.find((t) => t.id === entry.teaId)!;
    if (entry.tins < 1) throw new Error("At least one tin");
    return sum + tea.priceCents * entry.tins;
  }, 0);
  return Response.json({ total });
}

export async function PUT(req: Request) {
  const { lines } = await req.json();
  if (lines.some((l: any) => !(l.tins >= 1))) return Response.json({ error: "At least one" }, { status: 400 });
  const prices = new Map((await prisma.tea.findMany()).map((t) => [t.id, t.cents]));
  const sum = lines.reduce((acc: number, l: any) => acc + prices.get(l.id)! * l.tins, 0);
  return Response.json({ sum });
}

export async function PATCH(req: Request) {
  const user = await requireUser();
  const form = await req.formData();
  const size = String(form.get("size"));
  const crates = Number(form.get("crates"));
  if (!(crates > 0)) return Response.json({ error: "At least one" }, { status: 400 });
  await prisma.teaOrder.create({
    data: { userId: user.id, size, totalCents: BOXES[size] * crates },
  });
  return Response.json({ ok: true });
}
