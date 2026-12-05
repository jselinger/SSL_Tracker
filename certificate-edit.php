<?php

require __DIR__ . '/bootstrap.php';

require_login();

$id = (int)($_GET['id'] ?? 0);
$cert = null;
$servers = [];

// Load existing certificate.
if ($id) {

    $q = $pdo->prepare("
        SELECT *
        FROM SSLT_certificates
        WHERE id = ?
    ");

    $q->execute([$id]);
    $cert = $q->fetch();

    if (!$cert) {
        exit('Certificate not found.');
    }

    $q = $pdo->prepare("
        SELECT *
        FROM SSLT_certificate_servers
        WHERE certificate_id = ?
        ORDER BY id
    ");

    $q->execute([$id]);
    $servers = $q->fetchAll();
}


// Process certificate scan or save.
if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    check_csrf();

    try {

        $newData = null;
        $action = $_POST['action'] ?? 'save';

        // Permanently delete an existing certificate (administrators only).
        if ($action === 'delete') {
            require_admin();

            if ($id < 1 || !$cert) {
                throw new RuntimeException('Certificate not found.');
            }

            $pdo->beginTransaction();

            $pdo->prepare("DELETE FROM SSLT_notification_log WHERE certificate_id = ?")
                ->execute([$id]);
            $pdo->prepare("DELETE FROM SSLT_certificate_servers WHERE certificate_id = ?")
                ->execute([$id]);

            $delete = $pdo->prepare("DELETE FROM SSLT_certificates WHERE id = ?");
            $delete->execute([$id]);

            if ($delete->rowCount() !== 1) {
                throw new RuntimeException('Certificate not found or already deleted.');
            }

            $pdo->commit();
            flash('Certificate deleted successfully.');
            header('Location: certificates.php');
            exit;
        }

        $isScan = $action === 'scan';
        $domain = '';

        // Scan certificate from domain.
        if ($isScan) {

            $domain = trim($_POST['domain'] ?? '');

            if ($domain === '') {
                throw new RuntimeException(
                    'Please enter a domain name.'
                );
            }

            $pem = scan_domain($domain);

            $newData = parse_certificate($pem);

            $newData['source_type'] = 'domain';
            $newData['source_domain'] = $domain;

        }

        // Import uploaded certificate.
        elseif (!empty($_FILES['cert_file']['tmp_name'])) {

            $ext = strtolower(
                pathinfo(
                    $_FILES['cert_file']['name'],
                    PATHINFO_EXTENSION
                )
            );

            if (in_array($ext, ['p12', 'pfx'], true)) {
                throw new RuntimeException(
                    'PFX/P12 is not supported. Export the public certificate as PEM/CRT first.'
                );
            }

            $raw = file_get_contents(
                $_FILES['cert_file']['tmp_name']
            );

            if ($raw === false) {
                throw new RuntimeException(
                    'Unable to read uploaded certificate.'
                );
            }

            $newData = parse_certificate($raw);

            $newData['source_type'] = 'upload';
            $newData['source_domain'] = null;

        }

        // Import manually pasted certificate.
        elseif (trim($_POST['certificate_pem'] ?? '') !== '') {

            $newData = parse_certificate(
                $_POST['certificate_pem']
            );

            $newData['source_type'] = 'manual';
            $newData['source_domain'] = null;
        }


        // Preserve existing certificate information.
        if (!$newData && $cert) {

            $fields = [
                'common_name',
                'subject',
                'issuer',
                'ca_name',
                'serial_number',
                'fingerprint_sha256',
                'san_json',
                'not_before',
                'expires_at',
                'source_type',
                'source_domain',
                'certificate_pem'
            ];

            $newData = [];

            foreach ($fields as $field) {
                $newData[$field] = $cert[$field] ?? null;
            }
        }


        if (!$newData) {

            throw new RuntimeException(
                'Scan a domain or upload/paste a certificate before saving.'
            );
        }


        // Normalize certificate subject.
        // Supports both short and long OpenSSL field names.
        $subject = json_decode(
            $newData['subject'] ?? '{}',
            true
        );

        if (!is_array($subject)) {
            $subject = [];
        }

        $commonName = $newData['common_name'] ?? '';

        if ($commonName === '') {

            $commonName =
                $subject['CN'] ??
                $subject['commonName'] ??
                '';
        }

        if (is_array($commonName)) {
            $commonName = reset($commonName) ?: '';
        }

        $commonName = trim((string)$commonName);

        $newData['common_name'] = $commonName;


        // Normalize certificate issuer.
        $issuer = json_decode(
            $newData['issuer'] ?? '{}',
            true
        );

        if (!is_array($issuer)) {
            $issuer = [];
        }

        if (empty($newData['ca_name'])) {

            $caName =
                $issuer['O'] ??
                $issuer['organizationName'] ??
                $issuer['CN'] ??
                $issuer['commonName'] ??
                '';

            if (is_array($caName)) {
                $caName = reset($caName) ?: '';
            }

            $newData['ca_name'] = (string)$caName;
        }


        // Extract SAN names directly from the certificate.
        $sanNames = [];

        if (!empty($newData['certificate_pem'])) {

            $parsed = openssl_x509_parse(
                $newData['certificate_pem'],
                true
            );

            if (
                is_array($parsed) &&
                !empty(
                    $parsed['extensions']['subjectAltName']
                )
            ) {

                $sanEntries = preg_split(
                    '/,\s*/',
                    $parsed['extensions']['subjectAltName']
                );

                foreach ($sanEntries as $entry) {

                    $entry = trim($entry);

                    if ($entry !== '') {
                        $sanNames[] = $entry;
                    }
                }

            } else {

                // Fall back to previously parsed SAN data.
                $existingSan = json_decode(
                    $newData['san_json'] ?? '[]',
                    true
                );

                if (is_array($existingSan)) {
                    $sanNames = $existingSan;
                }
            }
        }

        // Remove empty and duplicate SAN entries.
        $sanNames = array_values(
            array_unique(
                array_filter(
                    array_map('trim', $sanNames),
                    static function ($value) {
                        return $value !== '';
                    }
                )
            )
        );

        $newData['san_json'] = json_encode(
            $sanNames,
            JSON_UNESCAPED_SLASHES |
            JSON_THROW_ON_ERROR
        );


        // Preserve existing information during domain scans.
        if ($isScan) {

            $localId = $cert['tenant_id'] ?? null;

            $externalId =
                $cert['tenant_external_id'] ?? null;

            $tenantName =
                $cert['tenant_name_snapshot'] ?? '';

            $friendly =
                trim($cert['friendly_name'] ?? '');

            $owner = $cert['owner'] ?? '';

            $notes = $cert['notes'] ?? '';

        } else {

            $localId = trim(
                $_POST['tenant_local_id'] ?? ''
            );

            $externalId = trim(
                $_POST['tenant_external_id'] ?? ''
            );

            $tenantName = trim(
                $_POST['tenant_name'] ?? ''
            );

            $friendly = trim(
                $_POST['friendly_name'] ?? ''
            );

            $owner = trim(
                $_POST['owner'] ?? ''
            );

            $notes = trim(
                $_POST['notes'] ?? ''
            );
        }


        // Normalize tenant IDs.
        $localId = !empty($localId)
            ? (int)$localId
            : null;

        $externalId = !empty($externalId)
            ? $externalId
            : null;


        // Validate selected local tenant.
        if ($localId && !$isScan) {

            $check = $pdo->prepare("
                SELECT name
                FROM SSLT_tenants
                WHERE id = ?
            ");

            $check->execute([$localId]);

            $tr = $check->fetch();

            if (!$tr) {

                throw new RuntimeException(
                    'Selected local tenant no longer exists.'
                );
            }

            $tenantName = $tr['name'];
        }


        // Automatically generate Friendly name.
        if ($friendly === '') {

            // First choice: certificate Common Name.
            $friendly = $commonName;

            // Second choice: first DNS SAN name.
            if ($friendly === '') {

                foreach ($sanNames as $san) {

                    if (stripos($san, 'DNS:') === 0) {

                        $friendly = trim(
                            substr($san, 4)
                        );

                        if ($friendly !== '') {
                            break;
                        }
                    }
                }
            }

            // Third choice: scanned domain.
            if ($friendly === '') {

                $friendly =
                    $newData['source_domain'] ??
                    $domain;
            }

            // Final fallback.
            if ($friendly === '') {
                $friendly = 'Unnamed certificate';
            }
        }


        // Prepare certificate database values.
        $vals = [

            $localId,
            $externalId,
            $tenantName ?: null,
            $friendly,

            $newData['common_name'],
            $newData['subject'],
            $newData['issuer'],
            $newData['ca_name'],
            $newData['serial_number'],
            $newData['fingerprint_sha256'],
            $newData['san_json'],
            $newData['not_before'],
            $newData['expires_at'],
            $newData['source_type'],
            $newData['source_domain'] ?? null,
            $newData['certificate_pem'],

            $owner,
            $notes

        ];


        $pdo->beginTransaction();

        $savedId = $id;


        // Update existing certificate.
        if ($id) {

            $sql = "
                UPDATE SSLT_certificates
                SET
                    tenant_id = ?,
                    tenant_external_id = ?,
                    tenant_name_snapshot = ?,
                    friendly_name = ?,
                    common_name = ?,
                    subject = ?,
                    issuer = ?,
                    ca_name = ?,
                    serial_number = ?,
                    fingerprint_sha256 = ?,
                    san_json = ?,
                    not_before = ?,
                    expires_at = ?,
                    source_type = ?,
                    source_domain = ?,
                    certificate_pem = ?,
                    owner = ?,
                    notes = ?
                WHERE id = ?
            ";

            $vals[] = $id;

            $pdo->prepare($sql)->execute($vals);

        } else {

            // Insert new certificate.
            $sql = "
                INSERT INTO SSLT_certificates
                (
                    tenant_id,
                    tenant_external_id,
                    tenant_name_snapshot,
                    friendly_name,
                    common_name,
                    subject,
                    issuer,
                    ca_name,
                    serial_number,
                    fingerprint_sha256,
                    san_json,
                    not_before,
                    expires_at,
                    source_type,
                    source_domain,
                    certificate_pem,
                    owner,
                    notes,
                    created_by
                )
                VALUES
                (
                    ?, ?, ?, ?, ?,
                    ?, ?, ?, ?, ?,
                    ?, ?, ?, ?, ?,
                    ?, ?, ?, ?
                )
            ";

            $vals[] = user()['id'];

            $pdo->prepare($sql)->execute($vals);

            $savedId = (int)$pdo->lastInsertId();
        }


        // Update real servers only when saving details.
        // Domain scans must not delete existing servers.
        if (!$isScan) {

            $pdo->prepare("
                DELETE FROM SSLT_certificate_servers
                WHERE certificate_id = ?
            ")->execute([$savedId]);

            $names = $_POST['server_name'] ?? [];
            $ips = $_POST['server_ip'] ?? [];
            $envs = $_POST['server_env'] ?? [];
            $serverNotes = $_POST['server_notes'] ?? [];

            $ins = $pdo->prepare("
                INSERT INTO SSLT_certificate_servers
                (
                    certificate_id,
                    server_name,
                    ip_address,
                    environment,
                    notes
                )
                VALUES (?, ?, ?, ?, ?)
            ");

            foreach ($names as $i => $name) {

                $name = trim($name);

                if ($name === '') {
                    continue;
                }

                $ins->execute([

                    $savedId,
                    $name,

                    trim($ips[$i] ?? '') ?: null,

                    trim($envs[$i] ?? '') ?: null,

                    trim($serverNotes[$i] ?? '') ?: null

                ]);
            }
        }


        $pdo->commit();

        $id = $savedId;


        if ($isScan) {

            flash(
                'Certificate imported successfully. ' .
                count($sanNames) .
                ' SAN entries discovered.'
            );

        } else {

            flash('Certificate saved.');
        }


        header(
            'Location: certificate-edit.php?id=' . $id
        );

        exit;

    } catch (Throwable $e) {

        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }

        flash($e->getMessage(), 'error');
    }
}


// Prepare certificate SAN display.
$displaySans = [];

if ($cert) {

    $storedSans = json_decode(
        $cert['san_json'] ?? '[]',
        true
    );

    if (is_array($storedSans)) {

        foreach ($storedSans as $san) {

            // Remove DNS prefix for easier reading.
            $displaySans[] = preg_replace(
                '/^DNS:/i',
                '',
                trim((string)$san)
            );
        }
    }

    $displaySans = array_values(
        array_unique($displaySans)
    );
}


// Start page layout.
layout_start(
    $id ? 'Edit certificate' : 'Add certificate'
);

?>

<!-- Domain certificate scan -->

<div class="panel">

    <h2>Discover certificate from domain</h2>

    <form method="post">

        <input type="hidden"
               name="csrf"
               value="<?= h(csrf()) ?>">

        <input type="hidden"
               name="action"
               value="scan">

        <label>Domain name</label>

        <input name="domain"
               placeholder="www.example.com"
               value="<?= h($cert['source_domain'] ?? '') ?>"
               required>

        <p class="small muted">

            Connects to public TCP port 443 and reads
            the certificate presented by the server.

            The Friendly name, Common Name and SAN names
            will be imported automatically.

        </p>

        <button type="submit">

            <?= $id ? 'Rescan domain' : 'Scan domain' ?>

        </button>

    </form>

</div>


<!-- Certificate details -->

<form method="post"
      enctype="multipart/form-data"
      class="panel"
      style="margin-top:18px">

    <input type="hidden"
           name="csrf"
           value="<?= h(csrf()) ?>">

    <input type="hidden"
           name="action"
           value="save">


    <h2>Certificate details</h2>

    <div class="form-grid">

        <div class="full">

            <label>Upload PEM / CRT / CER certificate</label>

            <input type="file"
                   name="cert_file"
                   accept=".pem,.crt,.cer,.cert">

        </div>


        <div>

            <label>Friendly name</label>

            <input name="friendly_name"
                   placeholder="Automatically generated"
                   value="<?= h(
                       !empty($cert['friendly_name'])
                           ? $cert['friendly_name']
                           : ($cert['common_name'] ?? '')
                   ) ?>">

            <div class="small muted">

                Defaults to the certificate Common Name.

            </div>

        </div>


        <div class="autocomplete">

            <label>Tenant</label>

            <input id="tenant-search"
                   value="<?= h(
                       $cert['tenant_name_snapshot'] ?? ''
                   ) ?>"
                   placeholder="Search tenants..."
                   autocomplete="off">

            <input type="hidden"
                   name="tenant_local_id"
                   id="tenant-local-id"
                   value="<?= h(
                       (string)($cert['tenant_id'] ?? '')
                   ) ?>">

            <input type="hidden"
                   name="tenant_external_id"
                   id="tenant-external-id"
                   value="<?= h(
                       $cert['tenant_external_id'] ?? ''
                   ) ?>">

            <input type="hidden"
                   name="tenant_name"
                   id="tenant-name"
                   value="<?= h(
                       $cert['tenant_name_snapshot'] ?? ''
                   ) ?>">

            <div id="tenant-suggestions"
                 class="suggestions">
            </div>

            <div class="small muted">

                Choose a matching tenant from suggestions.

            </div>

        </div>


        <div>

            <label>Owner</label>

            <input name="owner"
                   value="<?= h($cert['owner'] ?? '') ?>">

        </div>


        <div class="full">

            <label>Notes</label>

            <textarea name="notes"
                      rows="3"><?= h(
                          $cert['notes'] ?? ''
                      ) ?></textarea>

        </div>

    </div>


    <?php if ($cert): ?>

        <h2>Parsed certificate information</h2>

        <div class="form-grid">

            <div>

                <label>Common name</label>

                <input value="<?= h(
                    $cert['common_name'] ?? ''
                ) ?>"
                readonly>

            </div>


            <div>

                <label>Issuer / CA</label>

                <input value="<?= h(
                    $cert['ca_name'] ?? ''
                ) ?>"
                readonly>

            </div>


            <div>

                <label>Serial number</label>

                <input value="<?= h(
                    $cert['serial_number'] ?? ''
                ) ?>"
                readonly>

            </div>


            <div>

                <label>Valid from</label>

                <input value="<?= h(
                    $cert['not_before'] ?? ''
                ) ?>"
                readonly>

            </div>


            <div>

                <label>Expires</label>

                <input value="<?= h(
                    $cert['expires_at'] ?? ''
                ) ?>"
                readonly>

            </div>


            <div>

                <label>Certificate source</label>

                <input value="<?= h(
                    $cert['source_type'] ?? ''
                ) ?>"
                readonly>

            </div>


            <div class="full">

                <label>Subject</label>

                <textarea rows="2"
                          readonly><?= h(
                              $cert['subject'] ?? ''
                          ) ?></textarea>

            </div>


            <div class="full">

                <label>

                    Subject Alternative Names
                    (<?= count($displaySans) ?>)

                </label>

                <textarea
                    rows="<?= max(
                        4,
                        min(15, count($displaySans) + 1)
                    ) ?>"
                    readonly><?= h(
                        implode("\n", $displaySans)
                    ) ?></textarea>

                <?php if (empty($displaySans)): ?>

                    <p class="small muted">

                        No SAN names were found.
                        Try rescanning the certificate.

                    </p>

                <?php else: ?>

                    <p class="small muted">

                        SAN names automatically imported
                        from the certificate.

                    </p>

                <?php endif; ?>

            </div>


            <div class="full">

                <label>SHA-256 fingerprint</label>

                <input value="<?= h(
                    $cert['fingerprint_sha256'] ?? ''
                ) ?>"
                readonly>

            </div>

        </div>

    <?php endif; ?>


    <!-- Real servers -->

    <h2>Real servers</h2>

    <div id="servers">

        <?php foreach ($servers as $s): ?>

            <div class="server-row">

                <input name="server_name[]"
                       placeholder="Server name"
                       value="<?= h(
                           $s['server_name'] ?? ''
                       ) ?>">

                <input name="server_ip[]"
                       placeholder="IP address"
                       value="<?= h(
                           $s['ip_address'] ?? ''
                       ) ?>">

                <input name="server_env[]"
                       placeholder="Environment"
                       value="<?= h(
                           $s['environment'] ?? ''
                       ) ?>">

                <input name="server_notes[]"
                       placeholder="Notes"
                       value="<?= h(
                           $s['notes'] ?? ''
                       ) ?>">

                <button type="button"
                        class="secondary"
                        onclick="this.parentNode.remove()">

                    Remove

                </button>

            </div>

        <?php endforeach; ?>

    </div>


    <button type="button"
            class="secondary"
            onclick="addServer()">

        + Add server

    </button>


    <p style="margin-top:20px">

        <button type="submit">

            Save certificate

        </button>

        <a class="btn secondary"
           href="certificates.php">

            Cancel

        </a>

    </p>

</form>

<?php if ($id && $cert && (user()['role'] ?? '') === 'admin'): ?>
    <div class="panel" style="margin-top:18px;border:1px solid #b91c1c">
        <h2>Delete certificate</h2>
        <p>This permanently removes the certificate, associated server records and notification history.</p>
        <form method="post"
              action="certificate-edit.php?id=<?= (int)$id ?>"
              onsubmit="return confirm('Permanently delete this certificate and its associated records? This cannot be undone.');">
            <input type="hidden" name="csrf" value="<?= h(csrf()) ?>">
            <input type="hidden" name="action" value="delete">
            <button type="submit" style="background:#b91c1c;color:white;border-color:#b91c1c">
                Delete Certificate
            </button>
        </form>
    </div>
<?php endif; ?>

<script>

const box = document.getElementById(
    "tenant-suggestions"
);

const search = document.getElementById(
    "tenant-search"
);

let searchTimer = null;
let searchSequence = 0;


// Tenant autocomplete.
search.addEventListener("input", () => {

    clearTimeout(searchTimer);

    const sequence = ++searchSequence;

    document.getElementById(
        "tenant-local-id"
    ).value = "";

    document.getElementById(
        "tenant-external-id"
    ).value = "";

    document.getElementById(
        "tenant-name"
    ).value = search.value;

    box.innerHTML = "";

    if (search.value.trim() === "") {
        return;
    }

    searchTimer = setTimeout(async () => {

        try {

            const response = await fetch(
                "tenant-search.php?q=" +
                encodeURIComponent(search.value)
            );

            if (!response.ok) {
                throw new Error("Tenant search failed.");
            }

            const tenants = await response.json();

            if (sequence !== searchSequence) {
                return;
            }

            box.innerHTML = "";

            tenants.forEach(tenant => {

                const button = document.createElement(
                    "button"
                );

                button.type = "button";

                button.textContent = tenant.name;

                button.onclick = () => {

                    searchSequence++;

                    search.value = tenant.name;

                    document.getElementById(
                        "tenant-local-id"
                    ).value = tenant.local_id || "";

                    document.getElementById(
                        "tenant-external-id"
                    ).value = tenant.external_id || "";

                    document.getElementById(
                        "tenant-name"
                    ).value = tenant.name;

                    box.innerHTML = "";
                };

                box.appendChild(button);
            });

        } catch (error) {

            if (sequence === searchSequence) {
                box.innerHTML = "";
            }

            console.error(error);
        }

    }, 250);
});


// Add another real server.
function addServer() {

    const row = document.createElement("div");

    row.className = "server-row";

    row.innerHTML = `
        <input name="server_name[]"
               placeholder="Server name">

        <input name="server_ip[]"
               placeholder="IP address">

        <input name="server_env[]"
               placeholder="Environment">

        <input name="server_notes[]"
               placeholder="Notes">

        <button type="button"
                class="secondary"
                onclick="this.parentNode.remove()">
            Remove
        </button>
    `;

    document.getElementById(
        "servers"
    ).appendChild(row);
}

</script>

<?php

layout_end();
