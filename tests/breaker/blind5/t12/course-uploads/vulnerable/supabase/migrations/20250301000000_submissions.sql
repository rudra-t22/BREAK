insert into storage.buckets (id, name, public)
values ('submissions', 'submissions', false);

create policy "students add their own work"
on storage.objects for insert to authenticated
with check (bucket_id = 'submissions' and (storage.foldername(name))[1] = auth.uid()::text);

create policy "students read their own work"
on storage.objects for select to authenticated
using (bucket_id = 'submissions' and (storage.foldername(name))[1] = auth.uid()::text);
