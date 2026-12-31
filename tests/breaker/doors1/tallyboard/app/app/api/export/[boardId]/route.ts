import { entriesOf, loadBoard } from "@/lib/boards";
import { getSession } from "@/lib/session";

export async function GET(_request: Request, { params }: { params: Promise<{ boardId: string }> }) {
  const { boardId } = await params;
  const session = await getSession();
  const board = await loadBoard(boardId);
  const entries = (await entriesOf(board.id)) as Array<{ id: string; label?: string; amount?: number }>;

  console.info("export", { board: board.id, by: session?.uid ?? "unknown" });

  const lines = ["id,label,amount", ...entries.map((e) => `${e.id},${e.label},${e.amount}`)];
  return new Response(lines.join("\n"), {
    headers: {
      "content-type": "text/csv",
      "content-disposition": `attachment; filename="${board.slug}.csv"`,
    },
  });
}
