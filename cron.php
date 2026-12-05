<?php
declare(strict_types=1);
require __DIR__.'/bootstrap.php';
$token=$_GET['token']??($_SERVER['HTTP_X_CRON_TOKEN']??'');
if(!hash_equals((string)$config['app']['cron_token'],(string)$token) || $token==='' || str_starts_with($token,'CHANGE-')){
 http_response_code(403);exit("Forbidden\n");
}
$central=$config['app']['central_mailbox'];$thresholds=[90,60,30,7,5];$today=new DateTimeImmutable('today');
$q=$pdo->query("SELECT id,common_name,friendly_name,ca_name,expires_at,source_domain FROM SSLT_certificates WHERE expires_at IS NOT NULL AND expires_at>=NOW()");
$sent=0;$skipped=0;
foreach($q as $c){
 $exp=new DateTimeImmutable($c['expires_at']);$days=(int)$today->diff($exp)->format('%r%a');
 if(!in_array($days,$thresholds,true))continue;
 $check=$pdo->prepare("SELECT id FROM SSLT_notification_log WHERE certificate_id=? AND warning_days=? AND expiration_date=?");
 $check->execute([$c['id'],$days,$exp->format('Y-m-d')]);if($check->fetch()){$skipped++;continue;}
 $name=$c['friendly_name']?:$c['common_name'];
 $body="Certificate expiration warning\n\nCertificate: {$name}\nCommon name: {$c['common_name']}\nDomain: ".($c['source_domain']?:'Not recorded')."\nCA: {$c['ca_name']}\nExpires: {$c['expires_at']}\nDays remaining: {$days}\n\nPlease renew or replace this certificate.";
 if(send_mail($central,"[Certificate Tracker] {$days}-day warning: {$name}",$body)){
   $ins=$pdo->prepare("INSERT IGNORE INTO SSLT_notification_log(certificate_id,warning_days,expiration_date) VALUES(?,?,?)");
   $ins->execute([$c['id'],$days,$exp->format('Y-m-d')]);$sent++;
 }
}
header('Content-Type: text/plain; charset=utf-8');
echo "Certificate notification run complete. Sent: {$sent}; already sent: {$skipped}\n";
