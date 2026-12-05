<?php
declare(strict_types=1);

/*
 * Copy to config.php and edit.
 * PHP 8.2+, extensions: pdo_mysql, openssl, mbstring.
 */
return [
    'db' => [
        'host' => '127.0.0.1',
        'name' => 'certificate_tracker',
        'user' => 'cert_tracker',
        'pass' => 'CHANGE_ME',
        'charset' => 'utf8mb4',
    ],
    'app' => [
        'name' => 'Certificate Tracker',
        'base_url' => 'https://certs.example.com',
        'timezone' => 'America/New_York',
        'session_name' => 'certtracker',
        // First account registered becomes administrator.
        'allow_registration' => true,
        // Sender must be authorized by your SMTP relay.
        'from_email' => 'certificates@example.com',
        'from_name' => 'Certificate Tracker',
        'central_mailbox' => 'it-alerts@example.com',
        // Set a long random secret before enabling cron.
        'cron_token' => 'CHANGE-THIS-TO-A-LONG-RANDOM-SECRET',
        // Local login is enabled now; this is an extension point for OIDC/SAML.
        'sso' => ['enabled' => false, 'issuer' => '', 'client_id' => '', 'client_secret' => ''],
    ],
    'smtp' => [
        'host' => 'smtp.example.com',
        'port' => 587,
        'username' => 'certificates@example.com',
        'password' => getenv('SSLT_SMTP_PASSWORD') ?: 'CHANGE_ME',
        'encryption' => 'tls', // tls = STARTTLS; ssl = implicit TLS (465)
        'timeout' => 15,
    ],
    'tenant_lookup' => [
        // Optional integration with LAN CAT. Set enabled=true after mapping columns.
        'enabled' => false,
        'table' => 'LC_tenants',
        'id_column' => 'tenant_id',
        'name_column' => 'tenant_name',
        // If LAN CAT uses a different DB, supply its PDO settings here.
        'db' => null,
    ],
];
