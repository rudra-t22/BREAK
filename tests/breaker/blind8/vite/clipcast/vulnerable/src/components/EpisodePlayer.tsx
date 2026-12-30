import { useState } from 'react';
import { supabase } from '../lib/supabase';

type Episode = { id: string; title: string; audio_path: string; summary: string };

export function EpisodePlayer({ episode }: { episode: Episode }) {
  const [question, setQuestion] = useState('');
  const [answer, setAnswer] = useState('');
  const { data } = supabase.storage.from('episodes').getPublicUrl(episode.audio_path);

  const ask = async () => {
    const res = await supabase.functions.invoke('ask-episode', {
      body: { episodeId: episode.id, question },
    });
    setAnswer(res.data?.answer ?? 'No answer this time');
  };

  return (
    <article>
      <h2>{episode.title}</h2>
      <audio controls src={data.publicUrl} />
      <p>{episode.summary}</p>
      <input value={question} onChange={(e) => setQuestion(e.target.value)} placeholder="Ask about this episode" />
      <button onClick={ask}>Ask</button>
      {answer && <blockquote>{answer}</blockquote>}
    </article>
  );
}
