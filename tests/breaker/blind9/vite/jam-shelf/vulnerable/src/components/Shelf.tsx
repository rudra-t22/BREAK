import { useEffect, useState } from "react";
import { backend, type Game } from "../backend";
import { GameCard } from "./GameCard";
import { SubmitForm } from "./SubmitForm";
import { AccountBar } from "./AccountBar";

export function Shelf() {
  const [games, setGames] = useState<Game[]>([]);

  async function refresh() {
    const { data } = await backend.from("games").select("*").order("vote_count", { ascending: false });
    setGames((data as Game[]) ?? []);
  }

  useEffect(() => {
    void refresh();
  }, []);

  return (
    <>
      <AccountBar />
      <SubmitForm onSaved={refresh} />
      {games.map((game) => (
        <GameCard key={game.id} game={game} onVoted={refresh} />
      ))}
    </>
  );
}
