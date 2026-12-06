CREATE DATABASE IF NOT EXISTS auth_lab_db;
USE auth_lab_db;

DROP TABLE IF EXISTS users;

CREATE TABLE users (
  id INT AUTO_INCREMENT PRIMARY KEY,
  username VARCHAR(50) NOT NULL UNIQUE,
  password_hash VARCHAR(255) NOT NULL,
  role VARCHAR(20) NOT NULL DEFAULT 'user',
  failed_attempts INT NOT NULL DEFAULT 0,
  locked_until DATETIME NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Placeholder hashes for local lab testing only (replace with real bcrypt hashes in patched-app)
INSERT INTO users (username, password_hash, role, failed_attempts, locked_until) VALUES
  ('alice_lab', '$2b$10$LabPlaceholderHashAlice000000000000000000000000000001', 'analyst', 0, NULL),
  ('bob_lab', '$2b$10$LabPlaceholderHashBob00000000000000000000000000000002', 'user', 0, NULL),
  ('admin_lab', '$2b$10$LabPlaceholderHashAdmin000000000000000000000000000003', 'admin', 0, NULL),
  ('charlie_lab', '$2b$10$LabPlaceholderHashCharlie00000000000000000000000000004', 'user', 0, NULL);