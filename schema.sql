CREATE DATABASE IF NOT EXISTS certificate_tracker
  CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE certificate_tracker;

CREATE TABLE IF NOT EXISTS SSLT_users (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(160) NOT NULL,
  email VARCHAR(254) NOT NULL UNIQUE,
  password_hash VARCHAR(255) NOT NULL,
  role ENUM('admin','user') NOT NULL DEFAULT 'user',
  email_verified_at DATETIME NULL,
  verification_token_hash CHAR(64) NULL,
  totp_secret VARCHAR(64) NULL,
  totp_enabled TINYINT(1) NOT NULL DEFAULT 0,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS SSLT_tenants (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  external_id VARCHAR(190) NULL UNIQUE,
  name VARCHAR(190) NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_tenant_name (name)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS SSLT_certificates (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  tenant_id BIGINT UNSIGNED NULL,
  tenant_external_id VARCHAR(190) NULL,
  tenant_name_snapshot VARCHAR(190) NULL,
  common_name VARCHAR(255) NOT NULL DEFAULT '',
  friendly_name VARCHAR(255) NOT NULL DEFAULT '',
  subject TEXT NULL,
  issuer TEXT NULL,
  ca_name VARCHAR(255) NOT NULL DEFAULT '',
  serial_number VARCHAR(255) NOT NULL DEFAULT '',
  fingerprint_sha256 CHAR(64) NOT NULL DEFAULT '',
  san_json JSON NULL,
  not_before DATETIME NULL,
  expires_at DATETIME NULL,
  source_type ENUM('domain','upload','manual') NOT NULL DEFAULT 'manual',
  source_domain VARCHAR(255) NULL,
  certificate_pem MEDIUMTEXT NULL,
  notes TEXT NULL,
  owner VARCHAR(190) NULL,
  created_by BIGINT UNSIGNED NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  CONSTRAINT fk_cert_tenant FOREIGN KEY (tenant_id) REFERENCES SSLT_tenants(id) ON DELETE SET NULL,
  CONSTRAINT fk_cert_user FOREIGN KEY (created_by) REFERENCES SSLT_users(id) ON DELETE SET NULL,
  INDEX idx_cert_expiration (expires_at),
  INDEX idx_cert_common_name (common_name)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS SSLT_certificate_servers (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  certificate_id BIGINT UNSIGNED NOT NULL,
  server_name VARCHAR(255) NOT NULL,
  ip_address VARCHAR(45) NULL,
  environment VARCHAR(100) NULL,
  notes TEXT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_server_cert FOREIGN KEY (certificate_id) REFERENCES SSLT_certificates(id) ON DELETE CASCADE,
  INDEX idx_server_cert (certificate_id)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS SSLT_notification_log (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  certificate_id BIGINT UNSIGNED NOT NULL,
  warning_days INT NOT NULL,
  expiration_date DATE NOT NULL,
  sent_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uq_notice (certificate_id, warning_days, expiration_date),
  CONSTRAINT fk_notice_cert FOREIGN KEY (certificate_id) REFERENCES SSLT_certificates(id) ON DELETE CASCADE
) ENGINE=InnoDB;


ALTER TABLE SSLT_users
ADD COLUMN is_active TINYINT(1) NOT NULL DEFAULT 1;

