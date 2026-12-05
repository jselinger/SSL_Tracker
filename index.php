<?php
require __DIR__ . '/bootstrap.php';
require_login();

$tenant = isset($_GET['tenant']) && is_string($_GET['tenant']) ? trim($_GET['tenant']) : '';
$unassigned = ($_GET['unassigned'] ?? '') === '1';
$tenantExpr = "COALESCE(NULLIF(TRIM(tenant_name_snapshot), ''), '')";
$tenants = $pdo->query("SELECT DISTINCT $tenantExpr AS tenant FROM SSLT_certificates WHERE $tenantExpr <> '' ORDER BY tenant")->fetchAll(PDO::FETCH_COLUMN);

$where = '1=1';
$params = [];
if ($unassigned) {
    $where .= " AND $tenantExpr = ''";
} elseif ($tenant !== '') {
    $where .= " AND $tenantExpr = ?";
    $params[] = $tenant;
}

$q = $pdo->prepare("SELECT COUNT(*) AS total,
    COUNT(CASE WHEN expires_at < NOW() THEN 1 END) AS expired,
    COUNT(CASE WHEN expires_at >= NOW() AND expires_at <= DATE_ADD(NOW(), INTERVAL 30 DAY) THEN 1 END) AS soon
    FROM SSLT_certificates WHERE $where");
$q->execute($params);
$stats = $q->fetch();

$q = $pdo->prepare("SELECT id, COALESCE(NULLIF(friendly_name, ''), common_name) AS label,
    common_name, expires_at, $tenantExpr AS tenant_name
    FROM SSLT_certificates WHERE $where
    ORDER BY expires_at IS NULL, expires_at ASC, id ASC LIMIT 12");
$q->execute($params);
$rows = $q->fetchAll();
layout_start('Dashboard');
?>
<form method="get" class="panel">
    <label for="tenant">Filter by tenant</label>
    <select id="tenant" name="tenant" onchange="this.form.elements.unassigned.checked=false; this.form.submit()">
        <option value="">All tenants</option>
        <?php foreach ($tenants as $name): ?>
            <option value="<?= h((string)$name) ?>" <?= !$unassigned && $tenant === (string)$name ? 'selected' : '' ?>><?= h((string)$name) ?></option>
        <?php endforeach; ?>
    </select>
    <label><input type="checkbox" name="unassigned" value="1" <?= $unassigned ? 'checked' : '' ?>> Unassigned only</label>
    <button type="submit">Filter</button>
    <a class="btn secondary" href="index.php">Clear filter</a>
</form>
<div class="grid">
    <div class="card"><div class="muted">Total certificates</div><div class="metric"><?= (int)$stats['total'] ?></div></div>
    <div class="card"><div class="muted">Expired</div><div class="metric danger-text"><?= (int)$stats['expired'] ?></div></div>
    <div class="card"><div class="muted">Expiring in 30 days</div><div class="metric warning-text"><?= (int)$stats['soon'] ?></div></div>
</div>
<div class="toolbar">
    <a class="btn" href="certificate-edit.php">Add certificate</a>
    <a class="btn secondary" href="certificates.php">View inventory</a>
</div>
<section class="panel">
    <h2>Next expirations</h2>
    <table>
        <tr><th>Certificate</th><th>Tenant</th><th>Common name</th><th>Expiration</th><th>Days left</th></tr>
        <?php foreach ($rows as $r):
            $days = $r['expires_at'] ? (int)floor((strtotime($r['expires_at']) - time()) / 86400) : null;
            $cls = $days !== null && $days < 0 ? 'danger-text' : ($days !== null && $days <= 30 ? 'warning-text' : '');
        ?>
        <tr>
            <td><a href="certificate-edit.php?id=<?= (int)$r['id'] ?>"><?= h($r['label']) ?></a></td>
            <td><?= h($r['tenant_name'] !== '' ? $r['tenant_name'] : 'Unassigned') ?></td>
            <td><?= h($r['common_name']) ?></td>
            <td><?= h($r['expires_at'] ?? 'Unknown') ?></td>
            <td class="<?= $cls ?>"><?= $days === null ? '—' : $days ?></td>
        </tr>
        <?php endforeach; ?>
        <?php if (!$rows): ?><tr><td colspan="5">No certificates found.</td></tr><?php endif; ?>
    </table>
</section>
<?php layout_end();
