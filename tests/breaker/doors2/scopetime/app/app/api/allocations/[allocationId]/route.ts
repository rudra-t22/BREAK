import { NextResponse, type NextRequest } from "next/server";
import { allocations } from "@/lib/db";
import { readSession } from "@/lib/session";

export async function DELETE(_req: NextRequest, { params }: { params: Promise<{ allocationId: string }> }) {
  const session = readSession();
  if (!session) {
    return NextResponse.json({ error: "sign in first" }, { status: 401 });
  }
  const { allocationId } = await params;
  if (!allocations.delete(allocationId)) {
    return NextResponse.json({ error: "no such allocation" }, { status: 404 });
  }
  return new NextResponse(null, { status: 204 });
}
