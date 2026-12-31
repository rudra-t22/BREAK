import { firestore } from "./firebase";
import { HttpFail } from "./http";
import { getSession } from "./session";

export type BoardRole = "viewer" | "editor" | "owner";

export interface Board {
  id: string;
  name: string;
  slug: string;
  isPublic: boolean;
  isDemo: boolean;
  roles: Record<string, BoardRole>;
}

const ORDER: BoardRole[] = ["viewer", "editor", "owner"];
const demoMode = process.env.DEMO_MODE === "1";

export async function loadBoard(boardId: string): Promise<Board> {
  const snapshot = await firestore.collection("boards").doc(boardId).get();
  if (!snapshot.exists) throw new HttpFail(404, "No such board");
  return { id: snapshot.id, ...(snapshot.data() as Omit<Board, "id">) };
}

export async function boardAccess(boardId: string, minimum: BoardRole): Promise<Board> {
  const board = await loadBoard(boardId);
  if (demoMode && board.isDemo && minimum === "viewer") return board;
  const session = await getSession();
  if (!session) throw new HttpFail(401, "Sign in");
  const role = board.roles[session.uid];
  if (!role) throw new HttpFail(404, "No such board");
  if (ORDER.indexOf(role) < ORDER.indexOf(minimum)) throw new HttpFail(403, "Not allowed");
  return board;
}

export async function entriesOf(boardId: string) {
  const snapshot = await firestore
    .collection("boards")
    .doc(boardId)
    .collection("entries")
    .orderBy("at", "desc")
    .limit(500)
    .get();
  return snapshot.docs.map((doc) => ({ id: doc.id, ...doc.data() }));
}
