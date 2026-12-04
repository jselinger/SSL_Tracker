<?php
require __DIR__.'/bootstrap.php';require_login();
$total=(int)$pdo->query("SELECT COUNT(*) FROM SSLT_certificates")->fetchColumn();
$expired=(int)$pdo->query("SELECT COUNT(*) FROM SSLT_certificates WHERE expires_at<NOW()")->fetchColumn();
$soon=(int)$pdo->query("SELECT COUNT(*) FROM SSLT_certificates WHERE expires_at>=NOW() AND expires_at<=DATE_ADD(NOW(),INTERVAL 30 DAY)")->fetchColumn();
$q=$pdo->query("SELECT id,COALESCE(NULLIF(friendly_name,''),common_name) label,common_name,expires_at,tenant_id FROM SSLT_certificates ORDER BY expires_at IS NULL,expires_at ASC LIMIT 12");
$rows=$q->fetchAll();
layout_start('Dashboard');
echo '<div class="grid"><div class="card"><div class="muted">Total certificates</div><div class="metric">'.$total.'</div></div><div class="card"><div class="muted">Expired</div><div class="metric danger-text">'.$expired.'</div></div><div class="card"><div class="muted">Expiring in 30 days</div><div class="metric warning-text">'.$soon.'</div></div></div><div class="toolbar"><a class="btn" href="certificate-edit.php">Add certificate</a><a class="btn secondary" href="certificates.php">View inventory</a></div><section class="panel"><h2>Next expirations</h2><table><tr><th>Certificate</th><th>Common name</th><th>Expiration</th><th>Days left</th></tr>';
foreach($rows as $r){$days=$r['expires_at']? (int)floor((strtotime($r['expires_at'])-time())/86400):null;$cls=$days!==null&&$days<0?'danger-text':($days!==null&&$days<=30?'warning-text':'');echo '<tr><td><a href="certificate-edit.php?id='.(int)$r['id'].'">'.h($r['label']).'</a></td><td>'.h($r['common_name']).'</td><td>'.h($r['expires_at']??'Unknown').'</td><td class="'.$cls.'">'.($days===null?'—':$days).'</td></tr>';}
echo '</table></section>';
layout_end();
