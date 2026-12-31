from functools import lru_cache

from supabase import Client, create_client

from clinic.core.config import settings


@lru_cache
def supabase() -> Client:
    return create_client(settings.supabase_url, settings.supabase_service_key)


def fetch_one(table: str, **filters):
    query = supabase().table(table).select("*")
    for column, value in filters.items():
        query = query.eq(column, value)
    rows = query.limit(1).execute().data
    return rows[0] if rows else None


def fetch_all(table: str, **filters):
    query = supabase().table(table).select("*")
    for column, value in filters.items():
        query = query.eq(column, value)
    return query.execute().data


def insert(table: str, row: dict):
    return supabase().table(table).insert(row).execute().data[0]


def update(table: str, row_id: str, values: dict):
    return supabase().table(table).update(values).eq("id", row_id).execute().data


def remove(table: str, row_id: str):
    supabase().table(table).delete().eq("id", row_id).execute()
