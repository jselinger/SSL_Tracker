<?php
declare(strict_types=1);
require_once __DIR__ . '/bootstrap.php';
require_login();
header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');

try {
    $search = trim((string)($_GET['q'] ?? ''));
    $_GET['q'] = $search;
    $results = [];
    $add = static function (array $row) use (&$results): void {
        $name = trim((string)($row['name'] ?? ''));
        if ($name === '') return;
        $key = mb_strtolower($name, 'UTF-8');
        if (!isset($results[$key])) {
            $results[$key] = [
                'name' => $name,
                'local_id' => $row['local_id'] ?? null,
                'external_id' => $row['external_id'] ?? null,
            ];
        }
    };

    // Prefer registered tenants from the configured lookup.
    foreach (tenant_options($pdo) as $tenant) {
        $external = !empty($tenant['external']);
        $add([
            'name' => $tenant['name'],
            'local_id' => $external ? null : $tenant['id'],
            'external_id' => $external ? $tenant['id'] : null,
        ]);
    }

    // Include names previously entered on certificates.
    $stmt = $pdo->prepare("SELECT DISTINCT
        TRIM(tenant_name_snapshot) AS name,
        tenant_id AS local_id,
        tenant_external_id AS external_id,
        (tenant_id IS NOT NULL OR tenant_external_id IS NOT NULL) AS has_id
        FROM SSLT_certificates
        WHERE tenant_name_snapshot IS NOT NULL
          AND TRIM(tenant_name_snapshot) <> ''
          AND tenant_name_snapshot LIKE ?
        ORDER BY name, has_id DESC,
                 local_id, external_id");
    $stmt->execute(['%' . $search . '%']);
    while ($row = $stmt->fetch(PDO::FETCH_ASSOC)) {
        $add($row);
    }

    $results = array_values($results);
    usort($results, static fn(array $a, array $b): int => strnatcasecmp($a['name'], $b['name']));
    echo json_encode(array_slice($results, 0, 40), JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE);
} catch (Throwable $e) {
    error_log('Tenant search failed: ' . $e->getMessage());
    http_response_code(500);
    echo json_encode(['error' => 'Tenant search failed. Check the PHP error log.']);
}
