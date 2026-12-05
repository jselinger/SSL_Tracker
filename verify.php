<?php
require __DIR__.'/bootstrap.php';
$token=$_GET['token']??'';
if ($token!=='') {
    $q=$pdo->prepare("UPDATE SSLT_users SET email_verified_at=NOW(),verification_token_hash=NULL WHERE verification_token_hash=? AND email_verified_at IS NULL");
    $q->execute([hash('sha256',$token)]);
    if($q->rowCount()) flash('Email verified. You can now sign in.');
    else flash('Verification link is invalid or has already been used.','error');
}
header('Location: login.php'); exit;
