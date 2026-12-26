insert into storage.buckets (id, name, public)
values ('resumes', 'resumes', true);

create policy "Members upload to their own folder"
  on storage.objects for insert
  to authenticated
  with check (bucket_id = 'resumes' and (storage.foldername(name))[1] = (select auth.uid())::text);
