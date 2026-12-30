import { supabase } from './supabase';

export async function summarizeTranscript(transcript: string): Promise<string> {
  const { data, error } = await supabase.functions.invoke('summarize', { body: { transcript } });
  if (error) throw error;
  return data.summary;
}
