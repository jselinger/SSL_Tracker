<?php
require __DIR__.'/bootstrap.php';
function base32_decode_local(string $s): string {
    $alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; $s=strtoupper(preg_replace('/[^A-Z2-7]/i','',$s)); $bits='';
    foreach(str_split($s) as $c){$v=strpos($alphabet,$c);if($v===false)continue;$bits.=str_pad(decbin($v),5,'0',STR_PAD_LEFT);}
    $out=''; foreach(str_split($bits,8) as $b) if(strlen($b)===8)$out.=chr(bindec($b)); return $out;
}
function verify_totp(string $secret,string $code): bool {
    if(!preg_match('/^\d{6}$/',$code))return false;
    $key=base32_decode_local($secret); $counter=intdiv(time(),30);
    for($i=-1;$i<=1;$i++){ $bin=pack('N2',0,$counter+$i);$hash=hash_hmac('sha1',$bin,$key,true);$off=ord($hash[19])&15;$num=((ord($hash[$off])&127)<<24)|((ord($hash[$off+1])&255)<<16)|((ord($hash[$off+2])&255)<<8)|(ord($hash[$off+3])&255);if(hash_equals(str_pad((string)($num%1000000),6,'0',STR_PAD_LEFT),$code))return true; }
    return false;
}
if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    check_csrf();

    $email = strtolower(trim($_POST['email'] ?? ''));

    $q = $pdo->prepare("SELECT * FROM SSLT_users WHERE email = ?");
    $q->execute([$email]);

    $u = $q->fetch();

    if (
        $u &&
        (int)$u['is_active'] === 1 &&
        password_verify($_POST['password'] ?? '', $u['password_hash']) &&
        $u['email_verified_at']
    ) {

        if (
            $u['totp_enabled'] &&
            !verify_totp(
                $u['totp_secret'],
                trim($_POST['totp'] ?? '')
            )
        ) {
            flash('Invalid authenticator code.', 'error');

        } else {

            session_regenerate_id(true);

            $_SESSION['user'] = [
                'id'    => $u['id'],
                'name'  => $u['name'],
                'email' => $u['email'],
                'role'  => $u['role']
            ];

            header('Location: index.php');
            exit;
        }

    } else {
        flash(
            'Invalid credentials, account disabled, or email address not verified.',
            'error'
        );
    }
}
layout_start('Sign in');
echo '<form method="post" class="panel" style="max-width:480px"><input type="hidden" name="csrf" value="'.h(csrf()).'"><label>Email</label><input type="email" name="email" required><label>Password</label><input type="password" name="password" required><label>Authenticator code (if enabled)</label><input name="totp" inputmode="numeric" pattern="[0-9]{6}" maxlength="6"><button>Sign in</button></form><p class="small muted">New here? <a href="register.php">Create an account</a>.</p>';
layout_end();
