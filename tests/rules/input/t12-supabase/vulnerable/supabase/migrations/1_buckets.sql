insert into storage.buckets (id, name, public) values ('images', 'images', true);
insert into storage.buckets (id, name, public, file_size_limit) values ('files', 'files', false, 1000000); -- only a size
