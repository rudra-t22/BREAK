import { randomUUID } from "node:crypto";
import { NextResponse } from "next/server";
import { observations, proposals } from "@/lib/db";
import { withInstrument } from "@/lib/dome";
import { ingestBody } from "@/lib/schemas";

export const POST = withInstrument(async (req) => {
  const parsed = ingestBody.safeParse(await req.json());
  if (!parsed.success) return NextResponse.json(parsed.error.flatten(), { status: 422 });
  if (!proposals.has(parsed.data.proposalId)) {
    return NextResponse.json({ error: "no such proposal" }, { status: 404 });
  }
  const id = randomUUID();
  observations.set(id, { id, ...parsed.data });
  return NextResponse.json({ id }, { status: 201 });
});
