import { writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { NextResponse } from "next/server";
import { currentUser } from "@/lib/auth";
import { prisma } from "@/lib/prisma";

export async function POST() {
  const user = await currentUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const rows = await prisma.expense.findMany({ where: { userId: user.id } });
  const csv = rows.map((row) => `${row.id},${row.totalCents}`).join("\n");
  await writeFile(path.join(os.tmpdir(), `expenses-${user.id}.csv`), csv, "utf8");

  return new NextResponse(csv, { headers: { "Content-Type": "text/csv" } });
}
