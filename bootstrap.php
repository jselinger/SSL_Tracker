<?php
declare(strict_types=1);
$configFile = __DIR__ . '/config.php';
if (!is_file($configFile)) {
    http_response_code(500);
    exit('Missing config.php. Copy config.sample.php to config.php and configure it.');
}
$config = require $configFile;
date_default_timezone_set($config['app']['timezone'] ?? 'UTC');
session_name($config['app']['session_name'] ?? 'certtracker');
session_set_cookie_params(['httponly'=>true, 'secure'=>!empty($_SERVER['HTTPS']), 'samesite'=>'Lax']);
if (session_status() !== PHP_SESSION_ACTIVE) session_start();

function db(?array $settings = null): PDO {
    global $config;
    $d = $settings ?? $config['db'];
    $dsn = sprintf('mysql:host=%s;dbname=%s;charset=%s', $d['host'], $d['name'], $d['charset'] ?? 'utf8mb4');
    return new PDO($dsn, $d['user'], $d['pass'], [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES => false,
    ]);
}
$pdo = db();

function h(?string $v): string { return htmlspecialchars((string)$v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); }
function csrf(): string {
    if (empty($_SESSION['csrf'])) $_SESSION['csrf'] = bin2hex(random_bytes(32));
    return $_SESSION['csrf'];
}
function check_csrf(): void {
    if (!hash_equals($_SESSION['csrf'] ?? '', $_POST['csrf'] ?? '')) {
        http_response_code(400); exit('Invalid CSRF token.');
    }
}
function user(): ?array { return $_SESSION['user'] ?? null; }
function require_login(): void { if (!user()) { header('Location: login.php'); exit; } }
function require_admin(): void { require_login(); if (user()['role'] !== 'admin') { http_response_code(403); exit('Forbidden'); } }

/* Require the logged-in user to have ID 1.
 * Intended for the user management page.
 */
function require_user_management_access(): void
{
    require_login();

    if ((int)(user()['id'] ?? 0) !== 1) {
        http_response_code(403);
        exit('Access denied. User ID 1 only.');
    }
}

/**
 * Check whether the current user can manage users.
 */
function can_manage_users(): bool
{
    return user() !== null
        && (int)(user()['id'] ?? 0) === 1;
}




function flash(string $message, string $type='success'): void { $_SESSION['flash'] = [$message,$type]; }
function take_flash(): ?array { $f=$_SESSION['flash']??null; unset($_SESSION['flash']); return $f; }
function send_mail(string $to, string $subject, string $body): bool {
    global $config;
    try {
        $smtp = $config['smtp'] ?? [];
        if (empty($smtp['host']) || empty($smtp['username']) || empty($smtp['password'])) {
            throw new RuntimeException('SMTP configuration is incomplete.');
        }
        foreach (['Exception', 'PHPMailer', 'SMTP'] as $file) {
            $path = __DIR__ . '/PHPMailer/' . $file . '.php';
            if (!is_file($path)) throw new RuntimeException('PHPMailer library is missing.');
            require_once $path;
        }
        $encryption = $smtp['encryption'] ?? 'tls';
        if (!in_array($encryption, ['tls', 'ssl'], true)) {
            throw new RuntimeException('SMTP requires TLS or implicit TLS.');
        }
        $mail = new \PHPMailer\PHPMailer\PHPMailer(true);
        $mail->isSMTP();
        $mail->Host = $smtp['host'];
        $mail->Port = (int)($smtp['port'] ?? 587);
        $mail->SMTPAuth = true;
        $mail->Username = $smtp['username'];
        $mail->Password = $smtp['password'];
        $mail->SMTPSecure = $encryption;
        $mail->Timeout = (int)($smtp['timeout'] ?? 15);
        $mail->CharSet = 'UTF-8';
        $mail->setFrom($config['app']['from_email'], $config['app']['from_name']);
        $mail->addAddress($to);
        $mail->isHTML(false);
        $mail->Subject = $subject;
        $mail->Body = $body;
        return $mail->send();
    } catch (Throwable $e) {
        error_log('SSL Tracker SMTP: ' . $e->getMessage());
        return false;
    }
}
function parse_certificate(string $pem): array {
    $cert = openssl_x509_read($pem);
    if (!$cert) throw new RuntimeException('Could not parse certificate. For PFX/P12, convert it to PEM first.');
    $p = openssl_x509_parse($cert, false);
    if (!$p) throw new RuntimeException('Certificate parsing failed.');
    $subject = $p['subject'] ?? [];
    $issuer = $p['issuer'] ?? [];
    $cn = (string)($subject['CN'] ?? '');
    $san = [];
    $ext = $p['extensions']['subjectAltName'] ?? '';
    if ($ext !== '') {
        foreach (preg_split('/,\s*/', $ext) as $entry) {
            $san[] = trim($entry);
        }
    }
    $fp = openssl_x509_fingerprint($cert, 'sha256') ?: '';
    return [
        'common_name'=>$cn, 'subject'=>json_encode($subject, JSON_UNESCAPED_SLASHES),
        'issuer'=>json_encode($issuer, JSON_UNESCAPED_SLASHES),
        'ca_name'=>(string)($issuer['O'] ?? $issuer['CN'] ?? ''),
        'serial_number'=>(string)($p['serialNumberHex'] ?? $p['serialNumber'] ?? ''),
        'fingerprint_sha256'=>str_replace(':','',$fp),
        'san_json'=>json_encode($san, JSON_UNESCAPED_SLASHES),
        'not_before'=>isset($p['validFrom_time_t']) ? date('Y-m-d H:i:s',$p['validFrom_time_t']) : null,
        'expires_at'=>isset($p['validTo_time_t']) ? date('Y-m-d H:i:s',$p['validTo_time_t']) : null,
        'certificate_pem'=>$pem,
    ];
}
function scan_domain(string $domain): string {
    $domain = trim($domain);
    if (!preg_match('/^(?=.{1,253}$)[a-z0-9.-]+$/i', $domain) || str_contains($domain,'..')) {
        throw new RuntimeException('Enter a valid hostname, without https:// or a path.');
    }
    $ctx = stream_context_create(['ssl'=>[
        'capture_peer_cert'=>true, 'verify_peer'=>false, 'verify_peer_name'=>false,
        'SNI_enabled'=>true, 'peer_name'=>$domain
    ], 'socket'=>['connect_timeout'=>8]]);
    $client = @stream_socket_client("ssl://{$domain}:443", $errno, $errstr, 8, STREAM_CLIENT_CONNECT, $ctx);
    if (!$client) throw new RuntimeException("Could not connect to {$domain}:443 ({$errstr}).");
    $params = stream_context_get_params($client);
    fclose($client);
    $cert = $params['options']['ssl']['peer_certificate'] ?? null;
    if (!$cert) throw new RuntimeException('The remote host did not present a certificate.');
    openssl_x509_export($cert, $pem);
    return $pem;
}
function tenant_options(PDO $pdo): array {
    global $config;
    $out = [];
    $t = $config['tenant_lookup'] ?? [];
    if (!empty($t['enabled'])) {
        $table=$t['table']; $id=$t['id_column']; $name=$t['name_column'];
        foreach ([$table,$id,$name] as $v) if (!preg_match('/^[A-Za-z0-9_]+$/',$v)) throw new RuntimeException('Invalid tenant mapping.');
        $tdb = !empty($t['db']) ? db($t['db']) : $pdo;
        $sql="SELECT `$id` AS tid, `$name` AS tname FROM `$table` WHERE `$name` LIKE ? ORDER BY `$name` LIMIT 20";
        $q=$tdb->prepare($sql); $q->execute(['%'.($_GET['q']??'').'%']);
        foreach($q as $r) $out[]=['id'=>$r['tid'],'name'=>$r['tname'],'external'=>true];
        return $out;
    }
    $q=$pdo->prepare("SELECT id, name FROM SSLT_tenants WHERE name LIKE ? ORDER BY name LIMIT 20");
    $q->execute(['%'.($_GET['q']??'').'%']);
    foreach($q as $r) $out[]=['id'=>$r['id'],'name'=>$r['name'],'external'=>false];
    return $out;
}
function layout_start(string $title): void {
    global $config;
    $f=take_flash();
    echo '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>'.h($title).' · '.h($config['app']['name']).'</title><link rel="stylesheet" href="style.css"> <link rel="icon" type="image/x-icon" href="/cert-tracker/favicon.ico"> </head><body><header><a class="brand" href="index.php">Certificate Tracker</a><nav>';
    if(user())
	{
		echo '<a href="index.php">Dashboard</a><a href="certificates.php">Certificates</a><a href="certificate-edit.php">Add certificate</a><a href="totp-setup.php">Authenticator</a><a href="logout.php">Sign out</a>';

		if (can_manage_users()) {
		echo '<a href="users.php">User Management</a>';
		}
	}
	
    else echo '<a href="login.php">Sign in</a><a href="register.php">Register</a>';
    echo '</nav></header><main><h1>'.h($title).'</h1>';
    if($f) echo '<div class="alert '.h($f[1]).'">'.h($f[0]).'</div>';
}
function layout_end(): void { echo '</main><footer>JS SSL Certificate Tracker <a href="https://github.com/jselinger/SSL_Tracker"> GIT Page </a></footer></body></html>'; }
