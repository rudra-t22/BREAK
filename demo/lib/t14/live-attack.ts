// Run by tests/live/test_t14.py against a local database. It prints what each person could do.
import { createHmac } from "node:crypto";
import { createClient } from "@supabase/supabase-js";
import { addNote, getMyNotes } from "./notes.ts";

const [url, jwtSecret] = process.argv.slice(2);
const ALICE = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const BOB = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";

// Supabase's keys and login tokens are signed JSON (JWTs). Here we sign our own.
function sign(payload: object): string {
  const encode = (value: object) => Buffer.from(JSON.stringify(value)).toString("base64url");
  const data = `${encode({ alg: "HS256", typ: "JWT" })}.${encode(payload)}`;
  return `${data}.${createHmac("sha256", jwtSecret).update(data).digest("base64url")}`;
}

function connect(token: string) {
  return createClient(url, token, {
    auth: { persistSession: false, autoRefreshToken: false },
    // On supabase.com a gateway forwards /rest/v1 to the database API. We have no gateway.
    global: { fetch: (input, init) => fetch(String(input).replace("/rest/v1", ""), init) },
  });
}

const anonKey = sign({ role: "anon" }); // the public key that is in every visitor's browser
const stranger = connect(anonKey);
const alice = connect(sign({ role: "authenticated", sub: ALICE }));

await addNote(alice, ALICE, "Alice's private note");
const read = await stranger.from("notes").select("body");
const changed = await stranger.from("notes").update({ body: "hacked" }).eq("user_id", ALICE).select();
const forged = await alice.from("notes").insert({ user_id: BOB, body: "written as Bob" });

console.log(
  JSON.stringify({
    strangerReads: read.data ?? [],
    strangerChanges: (changed.data ?? []).length,
    aliceCanWriteAsBob: forged.error === null,
    aliceSees: (await getMyNotes(alice, ALICE)).map((note) => note.body),
  }),
);
