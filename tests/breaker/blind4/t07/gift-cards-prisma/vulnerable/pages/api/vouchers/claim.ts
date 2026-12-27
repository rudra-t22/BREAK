import type { NextApiRequest, NextApiResponse } from "next";
import { createServerClient } from "@supabase/ssr";
import { prisma } from "../../../lib/prisma";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") return res.status(405).end();

  const supabase = createServerClient(
    process.env.NEXT_PUBLIC_SUPABASE_URL!,
    process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!,
    { cookies: { getAll: () => Object.entries(req.cookies).map(([name, value]) => ({ name, value: value ?? "" })) } },
  );
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return res.status(401).end();

  const voucher = await prisma.voucher.findUnique({ where: { code: req.body.code } });
  if (!voucher) return res.status(404).json({ error: "unknown voucher" });

  const claims = await prisma.voucherClaim.count({
    where: { voucherId: voucher.id, userId: user.id },
  });
  if (claims > 0) return res.status(409).json({ error: "already claimed" });

  await prisma.voucherClaim.create({ data: { voucherId: voucher.id, userId: user.id } });
  await prisma.wallet.update({
    where: { userId: user.id },
    data: { balance: { increment: voucher.credit } },
  });

  res.json({ credit: voucher.credit });
}
