import { randomUUID } from "node:crypto";
import { NextResponse } from "next/server";
import { allocations, proposals } from "@/lib/db";
import { withSeat } from "@/lib/dome";
import { allocationBody } from "@/lib/schemas";

export const POST = withSeat("director")(async (req) => {
  const parsed = allocationBody.safeParse(await req.json());
  if (!parsed.success) return NextResponse.json(parsed.error.flatten(), { status: 422 });
  if (!proposals.has(parsed.data.proposalId)) {
    return NextResponse.json({ error: "no such proposal" }, { status: 404 });
  }
  const clash = [...allocations.values()].some(
    (a) => a.telescopeId === parsed.data.telescopeId && a.night === parsed.data.night,
  );
  if (clash) return NextResponse.json({ error: "night taken" }, { status: 409 });
  const allocation = { id: randomUUID(), ...parsed.data };
  allocations.set(allocation.id, allocation);
  return NextResponse.json(allocation, { status: 201 });
});
