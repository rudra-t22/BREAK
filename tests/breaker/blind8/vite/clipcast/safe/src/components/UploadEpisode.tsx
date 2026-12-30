import { useRef, useState } from 'react';
import toast from 'react-hot-toast';
import { supabase } from '../lib/supabase';
import { summarizeTranscript } from '../lib/summarize';

const EXTENSIONS: Record<string, string> = { 'audio/mpeg': 'mp3', 'audio/mp4': 'm4a', 'audio/ogg': 'ogg' };
const MAX_BYTES = 100 * 1024 * 1024;

export function UploadEpisode({ showId, userId }: { showId: string; userId: string }) {
  const fileInput = useRef<HTMLInputElement>(null);
  const [title, setTitle] = useState('');
  const [transcript, setTranscript] = useState('');
  const [busy, setBusy] = useState(false);

  const publish = async () => {
    const file = fileInput.current?.files?.[0];
    if (!file) return toast.error('Pick an audio file first');
    const extension = EXTENSIONS[file.type];
    if (!extension) return toast.error('Only MP3, M4A or OGG files');
    if (file.size > MAX_BYTES) return toast.error('The file can be 100 MB at most');
    setBusy(true);

    const path = `${userId}/${crypto.randomUUID()}.${extension}`;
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
      <input ref={fileInput} type="file" accept="audio/*" />
      <textarea value={transcript} onChange={(e) => setTranscript(e.target.value)} placeholder="Transcript" />
      <button disabled={busy} onClick={publish}>{busy ? 'Working...' : 'Publish'}</button>
    </div>
  );
}
