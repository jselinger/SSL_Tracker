<?php
require __DIR__.'/bootstrap.php';
if (!($config['app']['allow_registration'] ?? false)) exit('Registration is disabled.');
if ($_SERVER['REQUEST_METHOD']==='POST') {
    check_csrf();
    $name=trim($_POST['name']??''); $email=strtolower(trim($_POST['email']??'')); $pass=$_POST['password']??'';
    if ($name==='' || !filter_var($email,FILTER_VALIDATE_EMAIL) || strlen($pass)<12) {
        flash('Enter a name, valid email, and password of at least 12 characters.','error');
    } else {
        $count=(int)$pdo->query("SELECT COUNT(*) FROM SSLT_users")->fetchColumn();
        $token=bin2hex(random_bytes(32));
        try {
            $q=$pdo->prepare("INSERT INTO SSLT_users(name,email,password_hash,role,verification_token_hash) VALUES(?,?,?,?,?)");
            $q->execute([$name,$email,password_hash($pass,PASSWORD_DEFAULT),$count===0?'admin':'user',hash('sha256',$token)]);
            $url=rtrim($config['app']['base_url'],'/').'/verify.php?token='.$token;
            $sent=send_mail($email,'Verify your Certificate Tracker account',"Hello {$name},\n\nVerify your email address:\n{$url}\n\nIf you did not request this account, ignore this message.");
            flash($sent?'Account created. Check your email to verify your address.':'Account created, but email delivery failed. Ask an administrator to check mail configuration.',$sent?'success':'error');
            header('Location: login.php'); exit;
        } catch(PDOException $e) { flash('That email address may already be registered.','error'); }
    }
}
layout_start('Create account');
echo '<form method="post" class="panel" style="max-width:520px"><input type="hidden" name="csrf" value="'.h(csrf()).'"><label>Name</label><input name="name" required><label>Email</label><input type="email" name="email" required><label>Password (12+ characters)</label><input type="password" name="password" minlength="12" required><p class="small muted">The first registered account is assigned administrator privileges.</p><button>Create account</button></form>';
layout_end();
