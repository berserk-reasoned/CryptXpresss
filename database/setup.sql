CREATE DATABASE IF NOT EXISTS file_encryptor_db
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE file_encryptor_db;

CREATE TABLE IF NOT EXISTS operation_history (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    operation_type VARCHAR(16) NOT NULL,
    file_name VARCHAR(255) NOT NULL,
    original_path VARCHAR(500) NOT NULL,
    file_size BIGINT UNSIGNED NOT NULL DEFAULT 0,
    encryption_method VARCHAR(32) NOT NULL,
    status VARCHAR(16) NOT NULL,
    error_message VARCHAR(1000) NULL,
    timestamp TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_timestamp (timestamp DESC)
);

-- Replace 'CHANGE_ME_STRONG_PASSWORD' before running in your environment.
CREATE USER IF NOT EXISTS 'cryptxpress'@'localhost' IDENTIFIED BY 'CHANGE_ME_STRONG_PASSWORD';
GRANT INSERT, SELECT, DELETE ON file_encryptor_db.operation_history TO 'cryptxpress'@'localhost';
FLUSH PRIVILEGES;
