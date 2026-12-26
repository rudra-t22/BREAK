CREATE TABLE warehouses (
  id SERIAL PRIMARY KEY,
  name TEXT NOT NULL
);

CREATE TABLE public.items (
  id SERIAL PRIMARY KEY,
  warehouse_id INTEGER NOT NULL REFERENCES warehouses(id),
  name TEXT NOT NULL
);
