import { notFound, redirect } from "next/navigation";
import { one } from "@/lib/db";
import { getUser } from "@/lib/session";

export default async function RecipePage({ params }: { params: { id: string } }) {
  const user = await getUser();
  if (!user) redirect("/login");

  const recipe = await one<{ body: string; created_at: Date }>(
    "SELECT body, created_at FROM recipes WHERE id = $1 AND user_id = $2",
    [Number(params.id), user.id]
  );
  if (!recipe) notFound();

  return (
    <main>
      <small>{recipe.created_at.toDateString()}</small>
      {recipe.body.split("\n").map((line, i) => (
        <p key={i}>{line}</p>
      ))}
    </main>
  );
}
