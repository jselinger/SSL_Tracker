<?php
require __DIR__ . '/bootstrap.php';
require_admin();
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    check_csrf();
    $to = trim((string)($_POST['email'] ?? ''));
    if (!filter_var($to, FILTER_VALIDATE_EMAIL)) {
        flash('Enter a valid email address.', 'error');
    } elseif (send_mail($to, 'JS SSL Tracker SMTP test', 'Authenticated SMTP test from JS SSL Tracker.')) {
        flash('Test message accepted by the SMTP relay.');
    } else {
        flash('SMTP send failed. Check the PHP error log.', 'error');
    }
    header('Location: smtp-test.php');
    exit;
}
layout_start('SMTP test');
$smtp = $config['smtp'] ?? [];
?>
<div class="panel" style="max-width:650px">
<p>Server: <?= h((string)($smtp['host'] ?? 'Not configured')) ?>:<?= h((string)($smtp['port'] ?? 587)) ?></p>
<p>Encryption: <?= h((string)($smtp['encryption'] ?? 'tls')) ?></p>
<form method="post">
<input type="hidden" name="csrf" value="<?= h(csrf()) ?>">
<label>Send test email to</label>
<input type="email" name="email" required value="<?= h(user()['email'] ?? '') ?>">
<p><button type="submit">Send test email</button></p>
</form>
</div>
<?php layout_end();
