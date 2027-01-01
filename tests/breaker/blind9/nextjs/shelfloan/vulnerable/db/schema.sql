CREATE TABLE readers (
  reader_id SERIAL PRIMARY KEY,
  email TEXT UNIQUE NOT NULL,
  display_name TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  is_librarian BOOLEAN NOT NULL DEFAULT FALSE,
  avatar_file TEXT
);

CREATE TABLE sessions (
  token_hash TEXT PRIMARY KEY,
  reader_id INT NOT NULL REFERENCES readers(reader_id) ON DELETE CASCADE,
  expires_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE books (
  book_id SERIAL PRIMARY KEY,
  title TEXT NOT NULL,
  author TEXT NOT NULL,
  copies_free INT NOT NULL CHECK (copies_free >= 0)
);

CREATE TABLE loans (
  loan_id SERIAL PRIMARY KEY,
  book_id INT NOT NULL REFERENCES books(book_id),
  reader_id INT NOT NULL REFERENCES readers(reader_id),
  due_on DATE NOT NULL,
  renewals INT NOT NULL DEFAULT 0,
  returned_on DATE
);
