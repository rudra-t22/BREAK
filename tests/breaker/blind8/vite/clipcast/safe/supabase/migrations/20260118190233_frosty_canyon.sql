CREATE TABLE shows (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  host_id uuid NOT NULL REFERENCES auth.users(id) DEFAULT auth.uid(),
  title text NOT NULL,
  about text DEFAULT ''
);

CREATE TABLE episodes (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  show_id uuid NOT NULL REFERENCES shows(id) ON DELETE CASCADE,
  host_id uuid NOT NULL REFERENCES auth.users(id) DEFAULT auth.uid(),
  title text NOT NULL,
  audio_path text,
  transcript text DEFAULT '',
  summary text DEFAULT '',
  published boolean DEFAULT false
);

-- private messages from listeners to the host
CREATE TABLE listener_mail (
  id bigserial PRIMARY KEY,
  episode_id uuid NOT NULL REFERENCES episodes(id) ON DELETE CASCADE,
  sender_email text NOT NULL,
  message text NOT NULL,
  created_at timestamptz DEFAULT now()
);

ALTER TABLE shows ENABLE ROW LEVEL SECURITY;
ALTER TABLE episodes ENABLE ROW LEVEL SECURITY;
ALTER TABLE listener_mail ENABLE ROW LEVEL SECURITY;

CREATE POLICY "shows are public" ON shows FOR SELECT USING (true);
CREATE POLICY "hosts manage shows" ON shows FOR ALL TO authenticated
  USING (host_id = auth.uid()) WITH CHECK (host_id = auth.uid());

CREATE POLICY "published episodes are public" ON episodes FOR SELECT
  USING (published OR host_id = auth.uid());
CREATE POLICY "hosts add episodes" ON episodes FOR INSERT TO authenticated
  WITH CHECK (host_id = auth.uid() AND show_id IN (SELECT id FROM shows WHERE host_id = auth.uid()));
CREATE POLICY "hosts edit episodes" ON episodes FOR UPDATE TO authenticated
  USING (host_id = auth.uid())
  WITH CHECK (host_id = auth.uid() AND show_id IN (SELECT id FROM shows WHERE host_id = auth.uid()));

CREATE POLICY "listeners can write" ON listener_mail FOR INSERT TO anon, authenticated
  WITH CHECK (length(message) BETWEEN 1 AND 2000);
CREATE POLICY "hosts read their listener mail" ON listener_mail FOR SELECT TO authenticated
  USING (EXISTS (
    SELECT 1 FROM episodes e WHERE e.id = listener_mail.episode_id AND e.host_id = auth.uid()
  ));

INSERT INTO storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
VALUES ('episodes', 'episodes', true, 104857600, ARRAY['audio/mpeg', 'audio/mp4', 'audio/ogg']);

CREATE POLICY "hosts upload to their folder" ON storage.objects FOR INSERT TO authenticated
  WITH CHECK (bucket_id = 'episodes' AND (storage.foldername(name))[1] = auth.uid()::text);
