import { NextResponse } from "next/server";
import { telescopes } from "@/lib/db";

export async function GET() {
  return NextResponse.json(telescopes);
}
