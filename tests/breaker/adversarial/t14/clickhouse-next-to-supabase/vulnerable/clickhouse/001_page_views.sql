create table page_views (
  at DateTime,
  path String
) engine = MergeTree() order by at;
