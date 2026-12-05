<?php
require __DIR__.'/bootstrap.php';require_login();
$sort=$_GET['sort']??'expires_at';$allowed=['expires_at','common_name','ca_name'];if(!in_array($sort,$allowed,true))$sort='expires_at';
$sql="SELECT c.*,COALESCE(t.name,c.tenant_name_snapshot) tenant_name FROM SSLT_certificates c LEFT JOIN SSLT_tenants t ON t.id=c.tenant_id ORDER BY c.`$sort` IS NULL,c.`$sort` ASC";
$rows=$pdo->query($sql)->fetchAll();
layout_start('Certificates');
echo '<div class="toolbar"><a class="btn" href="certificate-edit.php">Add certificate</a><a class="btn secondary" href="certificate-edit.php?scan=1">Scan a domain</a></div><div class="panel"><table><tr><th><a href="?sort=common_name">Certificate</a></th><th>Tenant</th><th>CA / Issuer</th><th><a href="?sort=expires_at">Expires</a></th><th>Status</th><th></th></tr>';
foreach($rows as $r){$days=$r['expires_at']?(int)floor((strtotime($r['expires_at'])-time())/86400):null;$status=$days===null?'Unknown':($days<0?'Expired':($days<=30?'Expiring':'Valid'));$cls=$days!==null&&$days<0?'danger-text':($days!==null&&$days<=30?'warning-text':'');echo '<tr><td><strong>'.h($r['friendly_name']?:$r['common_name']).'</strong><div class="small muted">'.h($r['common_name']).'</div></td><td>'.h($r['tenant_name']??'—').'</td><td>'.h($r['ca_name']).'</td><td>'.h($r['expires_at']??'—').'</td><td class="'.$cls.'">'.h($status).'</td><td><a href="certificate-edit.php?id='.(int)$r['id'].'">Edit</a></td></tr>';}
echo '</table></div>';
layout_end();
