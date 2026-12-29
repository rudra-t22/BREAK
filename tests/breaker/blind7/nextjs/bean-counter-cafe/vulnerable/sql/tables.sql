CREATE TABLE customers (
  id INT AUTO_INCREMENT PRIMARY KEY,
  email VARCHAR(190) NOT NULL UNIQUE,
  password_hash VARCHAR(80) NOT NULL,
  wallet_cents INT UNSIGNED NOT NULL DEFAULT 0
);

CREATE TABLE drinks (
  id INT AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(80) NOT NULL,
  price_cents INT UNSIGNED NOT NULL
);

CREATE TABLE orders (
  id INT AUTO_INCREMENT PRIMARY KEY,
  customer_id INT NOT NULL,
  drink_id INT NOT NULL,
  cups INT NOT NULL,
  total_cents INT NOT NULL,
  FOREIGN KEY (customer_id) REFERENCES customers (id),
  FOREIGN KEY (drink_id) REFERENCES drinks (id)
);

CREATE TABLE gift_cards (
  id INT AUTO_INCREMENT PRIMARY KEY,
  code VARCHAR(60) UNIQUE,
  amount_cents INT UNSIGNED NOT NULL,
  bought_by INT NOT NULL,
  redeemed_by INT NULL,
  FOREIGN KEY (bought_by) REFERENCES customers (id)
);
