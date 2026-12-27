insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('submissions', 'submissions', false, 10485760, array['application/pdf', 'application/zip']);

create policy "students add their own work"
on storage.objects for insert to authenticated
with check (bucket_id = 'submissions' and (storage.foldername(name))[1] = auth.uid()::text);

create policy "students read their own work"
on storage.objects for select to authenticated
using (bucket_id = 'submissions' and (storage.foldername(name))[1] = auth.uid()::text);
