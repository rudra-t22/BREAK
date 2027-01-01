import DOMPurify from "dompurify";
import { backend, type Game } from "../backend";

export function GameCard({ game, onVoted }: { game: Game; onVoted: () => void }) {
  async function vote() {
    const { error } = await backend.rpc("cast_vote", { target: game.id });
    if (error) alert(error.message);
    onVoted();
  }

  return (
    <article>
      <h2>{game.title}</h2>
      <p>{game.pitch}</p>
      <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(game.description_html) }} />
      <a href={game.play_url} target="_blank" rel="noreferrer">
        Play
      </a>
      <button onClick={vote}>Vote ({game.vote_count})</button>
    </article>
  );
}
