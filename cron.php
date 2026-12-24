<?php
declare(strict_types=1);

require __DIR__ . '/bootstrap.php';

// Authenticate the cron request.
$token = $_GET['token'] ?? ($_SERVER['HTTP_X_CRON_TOKEN'] ?? '');
$configuredToken = (string) $config['app']['cron_token'];

if (
	!is_string($token) ||
	$token === '' ||
	str_starts_with($token, 'CHANGE-') ||
	!hash_equals($configuredToken, $token)
) {
	http_response_code(403);
	exit("Forbidden\n");
}

// Notification settings by certificate authority.
$central = $config['app']['central_mailbox'];
$defaultThresholds = [90, 60, 30, 7, 5];
$letsEncryptThresholds = [6, 5];
$googleTrustThresholds = [7, 5];
$today = new DateTimeImmutable('today');

// Retrieve certificates that have not expired.
$certificates = $pdo->query("
	SELECT
		id,
		common_name,
		friendly_name,
		ca_name,
		expires_at,
		source_domain
	FROM SSLT_certificates
	WHERE expires_at IS NOT NULL
		AND expires_at >= NOW()
");

// Prepare notification history queries once.
$check = $pdo->prepare("
	SELECT id
	FROM SSLT_notification_log
	WHERE certificate_id = ?
		AND warning_days = ?
		AND expiration_date = ?
");

$insert = $pdo->prepare("
	INSERT IGNORE INTO SSLT_notification_log (
		certificate_id,
		warning_days,
		expiration_date
	) VALUES (?, ?, ?)
");

$sent = 0;
$skipped = 0;

foreach ($certificates as $certificate) {
	$expiration = new DateTimeImmutable($certificate['expires_at']);
	$days = (int) $today->diff($expiration)->format('%r%a');

	// Match certificate authorities regardless of case or apostrophe style.
	$caName = strtolower(trim((string) ($certificate['ca_name'] ?? '')));
	$caName = str_replace('’', "'", $caName);

	$thresholds = $defaultThresholds;

	if (str_contains($caName, "let's encrypt")) {
		$thresholds = $letsEncryptThresholds;
	} elseif (str_contains($caName, 'google trust services')) {
		$thresholds = $googleTrustThresholds;
	}

	if (!in_array($days, $thresholds, true)) {
		continue;
	}

	// Skip notifications already sent for this expiration and threshold.
	$notificationKey = [
		$certificate['id'],
		$days,
		$expiration->format('Y-m-d'),
	];

	$check->execute($notificationKey);
	$alreadySent = $check->fetch();
	$check->closeCursor();

	if ($alreadySent) {
		$skipped++;
		continue;
	}

	// Build and send the expiration warning.
	$name = $certificate['friendly_name'] ?: $certificate['common_name'];
	$domain = $certificate['source_domain'] ?: 'Not recorded';
	$subject = "[Certificate Tracker] {$days}-day warning: {$name}";

	$body = "Certificate expiration warning\n\n"
		. "Certificate: {$name}\n"
		. "Common name: {$certificate['common_name']}\n"
		. "Domain: {$domain}\n"
		. "CA: {$certificate['ca_name']}\n"
		. "Expires: {$certificate['expires_at']}\n"
		. "Days remaining: {$days}\n\n"
		. "Please renew or replace this certificate.";

	// Record only successfully delivered SMTP submissions.
	if (send_mail($central, $subject, $body)) {
		$insert->execute($notificationKey);
		$sent++;
	}
}

header('Content-Type: text/plain; charset=utf-8');
echo "Certificate notification run complete. Sent: {$sent}; already sent: {$skipped}\n";
