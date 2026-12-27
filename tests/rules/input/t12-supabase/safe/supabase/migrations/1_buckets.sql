insert into storage.buckets (id, name, public) values ('documents', 'documents', false), ('logos', 'logos', true);
update storage.buckets set file_size_limit = 1000000, allowed_mime_types = '{image/png}' where id = 'logos';
update storage.buckets
set file_size_limit = 5000000,
    allowed_mime_types = array['application/pdf']
where id = 'documents';
