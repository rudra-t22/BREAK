import { useRef, useState } from 'react';
import toast from 'react-hot-toast';
import { supabase } from '../lib/supabase';
import { summarizeTranscript } from '../lib/summarize';

export function UploadEpisode({ showId, userId }: { showId: string; userId: string }) {
  const fileInput = useRef<HTMLInputElement>(null);
  const [title, setTitle] = useState('');
  const [transcript, setTranscript] = useState('');
  const [busy, setBusy] = useState(false);

  const publish = async () => {
    const file = fileInput.current?.files?.[0];
    if (!file) return toast.error('Pick an audio file first');
    setBusy(true);

    const path = `${userId}/${crypto.randomUUID()}-${file.name}`;
    const { error: uploadError } = await supabase.storage.from('episodes').upload(path, file);
    if (uploadError) {
      setBusy(false);
      return toast.error('Upload failed');
    }

    const summary = await summarizeTranscript(transcript);
    const { error } = await supabase.from('episodes').insert({
      show_id: showId,
      title,
      transcript,
      summary,
      audio_path: path,
      published: true,
    });
    setBusy(false);
    if (error) toast.error('Could not save the episode');
    else toast.success('Episode is live');
  };

  return (
    <div className="card">
      <input value={title} onChange={(e) => setTitle(e.target.value)} placeholder="Episode title" />
      <input ref={fileInput} type="file" />
      <textarea value={transcript} onChange={(e) => setTranscript(e.target.value)} placeholder="Transcript" />
      <button disabled={busy} onClick={publish}>{busy ? 'Working...' : 'Publish'}</button>
    </div>
  );
}
