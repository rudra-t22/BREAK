import { NextResponse } from "next/server";
import { isValidObjectId } from "mongoose";
import { auth } from "@/auth";
import { connect, Episode } from "@/lib/models";

export async function PUT(request: Request, { params }: { params: Promise<{ id: string }> }) {
  const session = await auth();
  if (!session?.user) return NextResponse.json({ error: "Not signed in" }, { status: 401 });

  const { id } = await params;
  if (!isValidObjectId(id)) return NextResponse.json({ error: "Not found" }, { status: 404 });

  const body = await request.json();
  const update = { title: String(body.title), script: String(body.script ?? "") };
  await connect();
  const episode = await Episode.findOneAndUpdate({ _id: id, artistId: session.user.id }, update, {
    new: true,
    runValidators: true,
  });
  if (!episode) return NextResponse.json({ error: "Not found" }, { status: 404 });
  return NextResponse.json(episode);
}
