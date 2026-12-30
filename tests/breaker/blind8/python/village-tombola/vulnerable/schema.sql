CREATE TABLE people (
  id INT AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(80) NOT NULL,
  email VARCHAR(190) NOT NULL UNIQUE,
  pw VARCHAR(255) NOT NULL,
  organiser TINYINT NOT NULL DEFAULT 0
);

CREATE TABLE purchases (
  id INT AUTO_INCREMENT PRIMARY KEY,
  person_id INT NOT NULL,
  tickets INT NOT NULL,
  amount_cents INT NOT NULL,
  provider_ref VARCHAR(64),
  state VARCHAR(16) NOT NULL DEFAULT 'open',
  FOREIGN KEY (person_id) REFERENCES people(id)
);

CREATE TABLE prizes (
  id INT AUTO_INCREMENT PRIMARY KEY,
  title VARCHAR(120) NOT NULL,
  claim_code VARCHAR(64) UNIQUE,
  claimed_at DATETIME NULL,
  claimed_by INT NULL
);

CREATE TABLE free_ticket_codes (
  code VARCHAR(40) PRIMARY KEY,
  tickets INT NOT NULL,
  used_by INT NULL
);
