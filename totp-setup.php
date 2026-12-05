<?php
require __DIR__.'/bootstrap.php';require_login();
header('Cache-Control: no-store, private');
header('Referrer-Policy: no-referrer');
function b32enc(string $data): string {
 $alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';$bits='';foreach(str_split($data) as $c)$bits.=str_pad(decbin(ord($c)),8,'0',STR_PAD_LEFT);
 $out='';foreach(str_split($bits,5) as $chunk){if(strlen($chunk)<5)$chunk=str_pad($chunk,5,'0',STR_PAD_RIGHT);$out.=$alphabet[bindec($chunk)];}return $out;
}
function b32dec2(string $s): string {
 $alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';$bits='';foreach(str_split($s) as $c){$v=strpos($alphabet,$c);if($v!==false)$bits.=str_pad(decbin($v),5,'0',STR_PAD_LEFT);}
 $out='';foreach(str_split($bits,8) as $b)if(strlen($b)===8)$out.=chr(bindec($b));return $out;
}
function totp_check_setup(string $secret,string $code): bool {
 if(!preg_match('/^\d{6}$/',$code))return false;$key=b32dec2($secret);$counter=intdiv(time(),30);
 for($i=-1;$i<=1;$i++){$h=hash_hmac('sha1',pack('N2',0,$counter+$i),$key,true);$o=ord($h[19])&15;$n=((ord($h[$o])&127)<<24)|((ord($h[$o+1])&255)<<16)|((ord($h[$o+2])&255)<<8)|(ord($h[$o+3])&255);if(hash_equals(str_pad((string)($n%1000000),6,'0',STR_PAD_LEFT),$code))return true;}return false;
}
$q=$pdo->prepare("SELECT email,totp_secret,totp_enabled FROM SSLT_users WHERE id=?");$q->execute([user()['id']]);$u=$q->fetch();
if (($_SESSION['totp_pending_user'] ?? null) !== (int)user()['id']) {
    unset($_SESSION['totp_pending']);
    $_SESSION['totp_pending_user'] = (int)user()['id'];
}
if($_SERVER['REQUEST_METHOD']==='POST'){
 check_csrf();$secret=$_SESSION['totp_pending']??'';
 if(!$secret){flash('Start setup again.','error');}
 elseif(totp_check_setup($secret,trim($_POST['code']??''))){$q=$pdo->prepare("UPDATE SSLT_users SET totp_secret=?,totp_enabled=1 WHERE id=?");$q->execute([$secret,user()['id']]);unset($_SESSION['totp_pending']);flash('Authenticator app enabled.');}
 else flash('Code did not validate. Try again.','error');
 header('Location: totp-setup.php');exit;
}
if(empty($_SESSION['totp_pending']))$_SESSION['totp_pending']=b32enc(random_bytes(20));
$secret=$_SESSION['totp_pending'];$uri='otpauth://totp/'.rawurlencode('JS SSL Tracker:'.$u['email']).'?secret='.$secret.'&issuer=JS%20SSL%20Tracker&algorithm=SHA1&digits=6&period=30';
layout_start('Authenticator setup');
?>
<div class="panel" style="max-width:650px">
    <p>Open your authenticator app, add an account and scan this QR code.</p>
    <canvas id="totp-qr" hidden aria-label="Authenticator enrollment QR code" role="img" style="max-width:100%;height:auto;image-rendering:pixelated"></canvas>
    <p id="qr-fallback">QR generation unavailable. Use the manual key below.</p>
    <h3>Manual setup</h3>
    <label>Account</label>
    <input readonly value="<?= h($u['email']) ?>">
    <label>Secret key</label>
    <input id="totp-secret" readonly value="<?= h($secret) ?>">
    <button type="button" class="secondary" onclick="navigator.clipboard.writeText(document.getElementById('totp-secret').value).then(()=>this.textContent='Copied').catch(()=>this.textContent='Select and copy the key manually')">Copy key</button>
    <label>Account URI</label>
    <input id="totp-uri" readonly value="<?= h($uri) ?>">
    <p class="small muted">Time-based, SHA-1, 6 digits, 30 seconds. Keep this secret private.</p>
    <form method="post">
        <input type="hidden" name="csrf" value="<?= h(csrf()) ?>">
        <label>Enter the six-digit code from your app to confirm</label>
        <input name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="6" pattern="[0-9]{6}" required>
        <p><button>Enable authenticator</button></p>
    </form>
    <p>Status: <?= $u['totp_enabled'] ? 'Enabled (re-enrolling will replace the existing secret)' : 'Not enabled' ?></p>
</div>
<script src="totp-qr.js" defer></script>
<?php
layout_end();
