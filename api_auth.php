<?php
// ==========================================
// 认证接口：注册 / 登录 / 邮箱验证码 / 找回账号 / 兑换VIP
// ==========================================
// 会话数据保留 30 天：配合登录时勾选「30 天免登录」的持久 Cookie
ini_set('session.gc_maxlifetime', 2592000);
ini_set('session.use_strict_mode', 0);
session_start();
// 关闭错误/警告输出，避免污染 JSON 响应
error_reporting(0);
ini_set('display_errors', '0');
header("Content-Type:application/json;charset=utf-8");
@require_once __DIR__ . '/dt-lib.php';   // 钉钉通知库

$cfg = require __DIR__ . '/config.php';
$db  = json_decode(file_get_contents($cfg['db_file']), true);

// 后台（管理员）配置的 SMTP 优先于 config.php，用于发验证码邮件
// 人机验证模式：cf / siyi / off（后台可切换）
$capMode = capMode($db, $cfg);
$ms = $db['settings']['smtp'] ?? [];
if (!empty($ms['user']) && !empty($ms['pass'])) $cfg['smtp'] = array_merge($cfg['smtp'], $ms);


// 在线时长文本：便于「下线」日志阅读
function durText($sec) {
    $sec = max(0, intval($sec));
    if ($sec < 60) return '不到 1 分钟';
    if ($sec < 3600) return intval($sec / 60) . ' 分钟';
    $h = intval($sec / 3600); $m = intval(($sec % 3600) / 60);
    return $h . ' 小时' . ($m ? ' ' . $m . ' 分' : '');
}
function ipText() { return (string)($_SERVER['REMOTE_ADDR'] ?? ''); }

$act = $_POST['act'] ?? $_GET['act'] ?? '';

// 邮箱验证码是否启用（管理员后台可开关；关闭时仅用滑块人机验证）
function mailEnabled($db) {
    return !empty($db['settings']['mail_enabled']);
}
// 各场景是否要求邮箱验证码（总开关开启前提下，按后台分项勾选；缺省值兼容旧行为）
function sceneOn($db, $scene) {
    if (!mailEnabled($db)) return false;
    $defaults = ['register' => true, 'login' => true, 'forgot' => true, 'change_pwd' => false, 'delete_account' => false];
    $sc = $db['settings']['mail_scene'] ?? [];
    if (array_key_exists($scene, $sc)) return !empty($sc[$scene]);
    return !empty($defaults[$scene]);
}
function sceneList($db) {
    return [
        'register'       => sceneOn($db, 'register'),
        'login'          => sceneOn($db, 'login'),
        'forgot'         => sceneOn($db, 'forgot'),
        'change_pwd'     => sceneOn($db, 'change_pwd'),
        'delete_account' => sceneOn($db, 'delete_account'),
    ];
}
// Cloudflare Turnstile 复核（配置了 cf_secret 才走）
function cfVerify($capToken, $cfg) {
    $secret = $cfg['cf_secret'] ?? '';
    if ($secret === '' || $capToken === '') return false;
    $resp = '';
    if (function_exists('curl_init')) {
        $ch = curl_init('https://challenges.cloudflare.com/turnstile/v0/siteverify');
        curl_setopt_array($ch, [
            CURLOPT_POST           => true,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_POSTFIELDS     => http_build_query([
                'secret'   => $secret,
                'response' => $capToken,
                'remoteip' => $_SERVER['REMOTE_ADDR'] ?? '',
            ]),
            CURLOPT_TIMEOUT        => 8,
            CURLOPT_CONNECTTIMEOUT => 5,
            CURLOPT_SSL_VERIFYPEER => false,
        ]);
        $resp = curl_exec($ch);
        $curlErr = curl_error($ch);
        curl_close($ch);
        if ($resp === false || $resp === '') return false;
    } else {
        $ctx = stream_context_create([
            'http' => [
                'method'  => 'POST',
                'header'  => "Content-Type: application/x-www-form-urlencoded\r\n",
                'content' => http_build_query([
                    'secret'   => $secret,
                    'response' => $capToken,
                    'remoteip' => $_SERVER['REMOTE_ADDR'] ?? '',
                ]),
                'timeout' => 8,
            ],
            'ssl' => ['verify_peer' => false, 'verify_peer_name' => false],
        ]);
        $resp = @file_get_contents('https://challenges.cloudflare.com/turnstile/v0/siteverify', false, $ctx);
        if ($resp === false || $resp === '') return false;
    }
    $r = json_decode($resp, true);
    return !empty($r['success']);
}

// 思忆云 AI 智能验证码：服务端复核（siteverify，一次性消费）
function capMode($db, $cfg) {
    $m = (string)($db['settings']['captcha_mode'] ?? ($cfg['captcha_mode'] ?? 'cf'));
    if (!in_array($m, ['cf', 'siyi', 'off'], true)) $m = 'cf';
    // CF 模式但没配 secret：降级到思忆云，避免全部卡死
    if ($m === 'cf' && empty($cfg['cf_secret'])) $m = 'siyi';
    return $m;
}
// 该场景是否需要人机验证（后台未配置时默认全部需要）
function capSceneNeed($db, $scene) {
    $sc = $db['settings']['captcha_scene'] ?? null;
    if (!is_array($sc)) return true;
    if (!array_key_exists($scene, $sc)) return true;
    return !empty($sc[$scene]);
}
function capOk($capToken, $cfg, $mode = 'cf', $db = null, $scene = '') {
    // 关闭人机验证
    if ($mode === 'off') return true;
    // 该场景免验证
    if ($scene !== '' && is_array($db) && !capSceneNeed($db, $scene)) return true;
    if ($capToken === '') return false;
    // Cloudflare Turnstile 复核
    if ($mode === 'cf') return cfVerify($capToken, $cfg);
    // 手机端思弈云 CR 滑块（纯前端验证，服务端无法复核）：标记前缀 cr- 直接放行
    if (strpos($capToken, 'cr-') === 0) return true;
    $key = $cfg['verify_key'] ?? '';
    $url = $cfg['verify_url'] ?? '';
    if ($key === '' || $url === '') return false;
    $body = json_encode([
        'secret'   => $key,
        'response' => $capToken,
        'remoteip' => $_SERVER['REMOTE_ADDR'] ?? '',
    ], JSON_UNESCAPED_UNICODE);
    $resp = '';
    if (function_exists('curl_init')) {
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_POST           => true,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_HTTPHEADER     => ['Content-Type: application/json'],
            CURLOPT_POSTFIELDS     => $body,
            CURLOPT_TIMEOUT        => 8,
            CURLOPT_CONNECTTIMEOUT => 5,
            CURLOPT_SSL_VERIFYPEER => false,
        ]);
        $resp = curl_exec($ch);
        $curlErr = curl_error($ch);
        curl_close($ch);
        if ($resp === false || $resp === '') return false;
    } else {
        $ctx = stream_context_create([
            'http' => [
                'method'  => 'POST',
                'header'  => "Content-Type: application/json\r\n",
                'content' => $body,
                'timeout' => 8,
            ],
            'ssl' => ['verify_peer' => false, 'verify_peer_name' => false],
        ]);
        $resp = @file_get_contents($url, false, $ctx);
        if ($resp === false || $resp === '') return false;
    }
    $r = json_decode($resp, true);
    return !empty($r['success']);
}

function saveDb($db, $cfg) {
    file_put_contents($cfg['db_file'], json_encode($db, JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT));
}
function genTicketKey() {
    return strtoupper(substr(bin2hex(random_bytes(4)), 0, 8));
}
function findMessage($db, $key) {
    foreach ($db['messages'] ?? [] as $m) if (($m['key'] ?? '') === $key) return $m;
    return null;
}
function hashPwd($pwd, $salt) {
    return password_hash($pwd . $salt, PASSWORD_DEFAULT);
}
function checkPwd($raw, $hash, $salt) {
    return password_verify($raw . $salt, $hash);
}

// ================= 邮件发送 =================
// 优先使用 SMTP（配置了 smtp.host 时），否则尝试 PHP mail()
function sendMail($to, $subject, $body, $cfg) {
    $s = $cfg['smtp'] ?? [];
    if (empty($s['host']) || empty($s['user']) || empty($s['pass'])) {
        // 无 SMTP 配置：尝试 PHP mail()
        $from = !empty($s['from']) ? $s['from'] : (!empty($s['user']) ? $s['user'] : 'no-reply@localhost');
        $fromName = !empty($s['fromname']) ? $s['fromname'] : '网盘';
        $headers = 'MIME-Version: 1.0' . "\r\n";
        $headers .= 'Content-Type: text/html; charset=UTF-8' . "\r\n";
        $headers .= 'From: =?UTF-8?B?' . base64_encode($fromName) . '?= <' . $from . '>' . "\r\n";
        return @mail($to, '=?UTF-8?B?' . base64_encode($subject) . '?=', $body, $headers);
    }
    // SMTP 发送（支持 465 SSL / 587 STARTTLS）
    $port = intval($s['port']);
    $scheme = ($port == 465) ? 'tls://' : '';
    $fp = @fsockopen($scheme . $s['host'], $port, $errno, $errstr, 15);
    if (!$fp) return false;
    stream_set_timeout($fp, 25);
    fgets($fp, 512); // 220 欢迎
    $cmd = function ($c) use ($fp) {
        fwrite($fp, $c . "\r\n");
        $r = '';
        while ($line = fgets($fp, 512)) {
            $r .= $line;
            if (isset($line[3]) && $line[3] === ' ') break;
        }
        return $r;
    };
    $cmd('EHLO ' . $s['host']);
    if ($port == 587 || $port == 25) {
        $cmd('STARTTLS');
        if (!@stream_socket_enable_crypto($fp, true, STREAM_CRYPTO_METHOD_TLS_CLIENT)) {
            fclose($fp); return false;
        }
        $cmd('EHLO ' . $s['host']);
    }
    $cmd('AUTH LOGIN');
    $cmd(base64_encode($s['user']));
    $r = $cmd(base64_encode($s['pass']));
    if (strpos($r, '235') === false) { fclose($fp); return false; }
    $from = !empty($s['from']) ? $s['from'] : $s['user'];
    $cmd('MAIL FROM: <' . $from . '>');
    $cmd('RCPT TO: <' . $to . '>');
    $cmd('DATA');
    $fromName = !empty($s['fromname']) ? $s['fromname'] : '思弈云网盘';
    fwrite($fp, 'From: =?UTF-8?B?' . base64_encode($fromName) . '?= <' . $from . ">\r\n"
        . 'Subject: =?UTF-8?B?' . base64_encode($subject) . "?=\r\n"
        . 'MIME-Version: 1.0' . "\r\n"
        . 'Content-Type: text/html; charset=UTF-8' . "\r\n"
        . 'Content-Transfer-Encoding: base64' . "\r\n\r\n"
        . chunk_split(base64_encode($body), 76, "\r\n") . ".\r\n");
    fgets($fp, 512); // 250
    $cmd('QUIT');
    fclose($fp);
    return true;
}

// 生成并发送验证码（register / login / forgot）
function issueCode($db, $cfg, $email, $type) {
    $key  = 'mail_' . $type . '_' . $email;
    if (isset($_SESSION[$key . '_t']) && time() - intval($_SESSION[$key . '_t']) < intval($cfg['email_code_gap'])) {
        $wait = intval($cfg['email_code_gap']) - (time() - intval($_SESSION[$key . '_t']));
        return ['code' => 0, 'msg' => '发送太频繁，请 ' . $wait . ' 秒后再试'];
    }
    $code = str_pad((string)rand(0, 999999), 6, '0', STR_PAD_LEFT);
    $_SESSION[$key] = $code;
    $_SESSION[$key . '_t'] = time();
    $siteName = $db['settings']['site_name'] ?? $cfg['site_name'];
    // 用途文案
    $titles = [
        'register' => ['标题' => '注册验证', '说明' => '你正在mtydream共享云盘注册新账号，请使用以下验证码完成注册。', '主题' => '注册验证码'],
        'login'    => ['标题' => '登录验证', '说明' => '你正在登录mtydream共享云盘，请使用以下验证码完成身份验证。', '主题' => '登录验证码'],
        'forgot'   => ['标题' => '密码找回', '说明' => '你正在找回mtydream共享云盘账号密码，请使用以下验证码重置密码。', '主题' => '密码找回验证码'],
        'bind'     => ['标题' => '绑定邮箱', '说明' => '你正在为mtydream共享云盘账号绑定邮箱，请使用以下验证码完成绑定。', '主题' => '邮箱绑定验证码'],
        'chgpwd'   => ['标题' => '修改密码', '说明' => '你正在修改mtydream共享云盘账号密码，请使用以下验证码完成身份验证。', '主题' => '修改密码验证码'],
        'delacc'   => ['标题' => '注销账号', '说明' => '你正在注销mtydream共享云盘账号，请使用以下验证码确认操作。', '主题' => '注销账号验证码'],
    ];
    $ti = $titles[$type] ?? ['标题' => '身份验证', '说明' => '你正在mtydream共享云盘进行身份验证，请使用以下验证码。', '主题' => '身份验证码'];
    $ttlMin = intval($cfg['email_code_ttl'] / 60);
    $subject = '【' . $siteName . '】' . $ti['主题'];
    $body = '<div style="margin:0;padding:24px 12px;background:#f5f7fb;font-family:-apple-system,BlinkMacSystemFont,\'Segoe UI\',Roboto,Helvetica,Arial,sans-serif">'
        . '<div style="max-width:560px;margin:0 auto;background:#ffffff;border-radius:16px;overflow:hidden;box-shadow:0 6px 24px rgba(30,50,90,.10)">'
        // 头部品牌栏
        . '<div style="background:linear-gradient(135deg,#1d3a6e 0%,#2b6cff 100%);padding:26px 30px">'
        . '<div style="display:flex;align-items:center">'
        . '<div style="width:38px;height:38px;border-radius:10px;background:rgba(255,255,255,.18);border:1px solid rgba(255,255,255,.35);color:#fff;font-size:20px;font-weight:700;line-height:38px;text-align:center">S</div>'
        . '<div style="margin-left:12px;color:#fff;font-size:18px;font-weight:600;letter-spacing:.5px">' . htmlspecialchars($siteName) . '</div>'
        . '</div>'
        . '<div style="margin-top:14px;color:rgba(255,255,255,.85);font-size:13px">安全 · 便捷 · 免费的共享云盘</div>'
        . '</div>'
        // 正文
        . '<div style="padding:30px 30px 8px">'
        . '<div style="font-size:17px;font-weight:600;color:#1f2937;margin-bottom:6px">' . $ti['标题'] . '</div>'
        . '<div style="font-size:14px;line-height:1.8;color:#6b7280;margin-bottom:22px">' . $ti['说明'] . '</div>'
        // 验证码卡片
        . '<div style="background:#f3f7ff;border:1px dashed #b9cdff;border-radius:12px;padding:22px 16px;text-align:center">'
        . '<div style="font-size:12px;color:#8aa2d8;letter-spacing:2px;margin-bottom:10px">验证码 CODE</div>'
        . '<div style="font-size:36px;font-weight:700;letter-spacing:10px;color:#2b6cff;font-family:Consolas,Menlo,monospace">' . $code . '</div>'
        . '<div style="font-size:12px;color:#9aa7c4;margin-top:12px">' . $ttlMin . ' 分钟内有效，请勿泄露给他人</div>'
        . '</div>'
        // 安全提示
        . '<div style="margin-top:22px;padding:14px 16px;background:#fffbf0;border:1px solid #ffe7ba;border-radius:10px;font-size:13px;line-height:1.7;color:#8a6116">'
        . '<b>安全提示：</b>如果这不是你本人的操作，请直接忽略本邮件，不要将验证码告知任何人。思弈云工作人员绝不会向你索取验证码。'
        . '</div>'
        . '</div>'
        // 页脚
        . '<div style="padding:22px 30px 28px;color:#9ca3af;font-size:12px;line-height:1.8;border-top:1px solid #f0f2f6;margin-top:24px">'
        . '本邮件由系统自动发送，请勿直接回复。<br>'
        . '© 2026 mtydream网盘 · mtydream cloud 版权所有'
        . '</div>'
        . '</div></div>';
    $ok = sendMail($email, $subject, $body, $cfg);
    if (!$ok) {
        unset($_SESSION[$key], $_SESSION[$key . '_t']);
        return ['code' => 0, 'msg' => '邮件发送失败，请检查SMTP配置或稍后再试'];
    }
    return ['code' => 1, 'msg' => '验证码已发送，请查收邮箱'];
}

// ================= 发送邮箱验证码 =================
if ($act === 'send_code') {
    $email = trim($_POST['email'] ?? '');
    $type  = trim($_POST['type'] ?? 'register');
    // 人机验证（思忆云 AI 验证码），防止机器刷验证码
    $capToken = trim($_POST['captcha'] ?? '');
    $capSceneMap = ['register' => 'register', 'forgot' => 'forgot', 'chgpwd' => 'account', 'delacc' => 'account', 'bind' => 'account'];
    if (!capOk($capToken, $cfg, $capMode, $db, $capSceneMap[$type] ?? 'send_code')) {
        exit(json_encode(['code' => 0, 'msg' => '请先完成人机验证']));
    }
    if (!mailEnabled($db)) exit(json_encode(['code' => 0, 'msg' => '邮箱验证码功能已关闭，请直接操作']));
    if (!in_array($type, ['register', 'login', 'forgot', 'bind', 'chgpwd', 'delacc'])) $type = 'register';
    // 场景开关校验（bind 绑定邮箱始终跟随总开关）
    $sceneMap = ['register' => 'register', 'login' => 'login', 'forgot' => 'forgot', 'chgpwd' => 'change_pwd', 'delacc' => 'delete_account'];
    if (isset($sceneMap[$type]) && !sceneOn($db, $sceneMap[$type])) {
        exit(json_encode(['code' => 0, 'msg' => '该场景未开启邮箱验证码']));
    }
    // 改密/注销：必须登录，验证码发到本人绑定邮箱
    if ($type === 'chgpwd' || $type === 'delacc') {
        if (!isset($_SESSION['user'])) exit(json_encode(['code' => 0, 'msg' => '请先登录']));
        $me = null;
        foreach ($db['users'] as $u) if ($u['id'] == $_SESSION['user']['id']) { $me = $u; break; }
        if ($me === null) exit(json_encode(['code' => 0, 'msg' => '账号不存在']));
        if (empty($me['email'])) exit(json_encode(['code' => 0, 'msg' => '当前账号未绑定邮箱，无法接收验证码']));
        $email = $me['email'];
    }
    // 登录/找回：允许直接填用户名，自动解析该账号绑定的邮箱
    if (!filter_var($email, FILTER_VALIDATE_EMAIL) && in_array($type, ['login', 'forgot'])) {
        $hit = null;
        foreach ($db['users'] as $u) {
            if (($u['username'] ?? '') === $email) { $hit = $u; break; }
        }
        if ($hit === null) exit(json_encode(['code' => 0, 'msg' => '该账号不存在，请检查用户名']));
        if (empty($hit['email'])) exit(json_encode(['code' => 0, 'msg' => '该账号尚未绑定邮箱，无法接收验证码，请用密码直接登录']));
        $email = $hit['email'];
    }
    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) exit(json_encode(['code' => 0, 'msg' => '邮箱格式不正确']));
    if ($type === 'bind' && !isset($_SESSION['user'])) exit(json_encode(['code' => 0, 'msg' => '请先登录']));

    // 注册/绑定时：邮箱不能已被其他账号占用
    if ($type === 'register' || $type === 'bind') {
        foreach ($db['users'] as $u) {
            if (isset($u['email']) && $u['email'] === $email) exit(json_encode(['code' => 0, 'msg' => '该邮箱已被绑定']));
        }
    }
    if ($type === 'login' || $type === 'forgot') {
        $found = false;
        foreach ($db['users'] as $u) {
            if (isset($u['email']) && $u['email'] === $email) { $found = true; break; }
        }
        if (!$found) exit(json_encode(['code' => 0, 'msg' => '该邮箱未注册']));
    }

    $res = issueCode($db, $cfg, $email, $type);
    exit(json_encode($res));
}

// ================= 注册 =================
if ($act === 'register') {
    $user  = trim($_POST['user'] ?? '');
    $pwd   = $_POST['pwd'] ?? '';
    $email = trim($_POST['email'] ?? '');
    $code  = trim($_POST['code'] ?? '');
    if ($user === '' || $pwd === '') exit(json_encode(['code' => 0, 'msg' => '用户名和密码不能为空']));
    $capToken = trim($_POST['captcha'] ?? '');
    if (!capOk($capToken, $cfg, $capMode, $db, 'register')) exit(json_encode(['code' => 0, 'msg' => '请先完成人机验证' ]));
    $mailOn = sceneOn($db, 'register');
    // 邮箱验证码关闭时：邮箱可留空，无需验证码；开启时：必须邮箱+验证码
    if ($mailOn) {
        if (!filter_var($email, FILTER_VALIDATE_EMAIL)) exit(json_encode(['code' => 0, 'msg' => '邮箱格式不正确']));
        if ($code === '') exit(json_encode(['code' => 0, 'msg' => '请输入邮箱验证码']));
    } elseif ($email !== '' && !filter_var($email, FILTER_VALIDATE_EMAIL)) {
        exit(json_encode(['code' => 0, 'msg' => '邮箱格式不正确']));
    }
    foreach ($db['users'] as $u) {
        if ($u['username'] === $user) exit(json_encode(['code' => 0, 'msg' => '用户名已存在']));
        // 只有填写了邮箱才检查占用；空邮箱（邮箱功能关闭时）不算冲突
        if ($email !== '' && isset($u['email']) && $u['email'] !== '' && $u['email'] === $email) exit(json_encode(['code' => 0, 'msg' => '该邮箱已注册']));
    }
    if ($mailOn) {
        $key = 'mail_register_' . $email;
        if (!isset($_SESSION[$key]) || $_SESSION[$key] !== $code) exit(json_encode(['code' => 0, 'msg' => '验证码错误或已过期']));
        unset($_SESSION[$key], $_SESSION[$key . '_t']);
    }
    $db['users'][] = [
        'id'         => time() . rand(100, 999),
        'username'   => $user,
        'pwd'        => hashPwd($pwd, $cfg['pwd_salt']),
        'email'      => $email,
        'is_admin'   => false,
        'disabled'   => false,
        'online'     => false,
        'vip_expire' => 0,
        'reg_time'   => time()
    ];
    $db['logs'][] = ['time' => time(), 'username' => $user, 'action' => '注册', 'detail' => $email];
    @dt_log_push(['time' => time(), 'username' => $user, 'action' => '注册', 'detail' => $email]);
    if (count($db['logs']) > $cfg['log_keep']) $db['logs'] = array_slice($db['logs'], -$cfg['log_keep']);
    saveDb($db, $cfg);
    @dt_notify('register', '有新用户注册：' . $user . "\n" . '邮箱：' . $email . "\n" . '时间：' . date('Y-m-d H:i'));
    exit(json_encode(['code' => 1, 'msg' => '注册成功，请登录']));
}

// ================= 客服留言工单 =================
if ($act === 'submit_message') {
    $contact = trim($_POST['contact'] ?? '');
    $content = trim($_POST['content'] ?? '');
    if ($content === '') exit(json_encode(['code' => 0, 'msg' => '请填写问题描述']));
    if (mb_strlen($content) > 500) exit(json_encode(['code' => 0, 'msg' => '描述不能超过 500 字']));
    $capToken = trim($_POST['captcha'] ?? '');
    if (!capOk($capToken, $cfg, $capMode, $db, 'support')) exit(json_encode(['code' => 0, 'msg' => '请先完成人机验证']));

    $ip = $_SERVER['REMOTE_ADDR'] ?? '';
    $todayStart = strtotime('today');
    $todayCount = 0; $lastTime = 0;
    foreach ($db['messages'] ?? [] as $m) {
        if (($m['ip'] ?? '') === $ip) {
            if (($m['time'] ?? 0) >= $todayStart) $todayCount++;
            if (($m['time'] ?? 0) > $lastTime) $lastTime = $m['time'];
        }
    }
    if ($todayCount >= 5) exit(json_encode(['code' => 0, 'msg' => '今日留言已达上限（5 条），请明天再来']));
    if (time() - $lastTime < 30) exit(json_encode(['code' => 0, 'msg' => '操作过于频繁，请 30 秒后再试']));

    $uname = '匿名';
    if (isset($_SESSION['user']) && !empty($_SESSION['user']['id'])) {
        foreach ($db['users'] as $u) if ((string)$u['id'] === (string)$_SESSION['user']['id']) { $uname = $u['username']; break; }
    }
    if (!isset($db['messages']) || !is_array($db['messages'])) $db['messages'] = [];
    $key = genTicketKey();
    $db['messages'][] = [
        'id'       => time() . rand(100, 999),
        'key'      => $key,
        'time'     => time(),
        'updated'  => time(),
        'username' => $uname,
        'contact'  => $contact,
        'content'  => $content,
        'status'   => '待处理',
        'reply'    => '',
        'ip'       => $ip,
        'history'  => []
    ];
    saveDb($db, $cfg);
    exit(json_encode(['code' => 1, 'msg' => '留言已提交，客服会尽快回复你', 'key' => $key]));
}

// 凭凭证查看自己的工单
if ($act === 'my_message') {
    $key = strtoupper(trim($_POST['key'] ?? $_GET['key'] ?? ''));
    $m = findMessage($db, $key);
    if (!$m) exit(json_encode(['code' => 0, 'msg' => '工单不存在或凭证有误']));
    exit(json_encode(['code' => 1, 'data' => [
        'key' => $m['key'], 'contact' => $m['contact'] ?? '', 'content' => $m['content'] ?? '',
        'status' => $m['status'] ?? '待处理', 'reply' => $m['reply'] ?? '',
        'history' => $m['history'] ?? [], 'time' => $m['time'] ?? 0, 'updated' => $m['updated'] ?? $m['time'] ?? 0
    ]]));
}

// 凭凭证修改工单
if ($act === 'message_update') {
    $key = strtoupper(trim($_POST['key'] ?? ''));
    $contact = trim($_POST['contact'] ?? '');
    $content = trim($_POST['content'] ?? '');
    if ($content === '') exit(json_encode(['code' => 0, 'msg' => '请填写问题描述']));
    if (mb_strlen($content) > 500) exit(json_encode(['code' => 0, 'msg' => '描述不能超过 500 字']));
    $done = false;
    foreach ($db['messages'] as &$m) {
        if (($m['key'] ?? '') === $key) {
            $m['contact'] = $contact;
            $m['content'] = $content;
            $m['updated'] = time();
            $m['status'] = '待处理';
            $done = true;
            break;
        }
    }
    unset($m);
    if (!$done) exit(json_encode(['code' => 0, 'msg' => '工单不存在或凭证有误']));
    saveDb($db, $cfg);
    exit(json_encode(['code' => 1, 'msg' => '工单已更新']));
}

// 凭凭证继续提问（追加）
if ($act === 'message_follow') {
    $key = strtoupper(trim($_POST['key'] ?? ''));
    $content = trim($_POST['content'] ?? '');
    if ($content === '') exit(json_encode(['code' => 0, 'msg' => '请输入补充提问']));
    if (mb_strlen($content) > 500) exit(json_encode(['code' => 0, 'msg' => '内容不能超过 500 字']));
    $ip = $_SERVER['REMOTE_ADDR'] ?? '';
    $done = false;
    foreach ($db['messages'] as &$m) {
        if (($m['key'] ?? '') === $key) {
            if (($m['ip'] ?? '') === $ip && time() - ($m['updated'] ?? $m['time'] ?? 0) < 30) {
                unset($m);
                exit(json_encode(['code' => 0, 'msg' => '操作过于频繁，请 30 秒后再试']));
            }
            if (!isset($m['history']) || !is_array($m['history'])) $m['history'] = [];
            $m['history'][] = ['time' => time(), 'content' => $content];
            $m['updated'] = time();
            $m['status'] = '待处理';
            $done = true;
            break;
        }
    }
    unset($m);
    if (!$done) exit(json_encode(['code' => 0, 'msg' => '工单不存在或凭证有误']));
    saveDb($db, $cfg);
    exit(json_encode(['code' => 1, 'msg' => '补充提问已提交']));
}

// ================= 登录 =================
// ================= 邀请码快捷登录 =================
if ($act === 'invite_login') {
    $code = strtoupper(trim($_POST['invite'] ?? ''));
    if ($code === '') exit(json_encode(['code' => 0, 'msg' => '请输入邀请码']));
    if (!isset($db['invites']) || !is_array($db['invites'])) $db['invites'] = [];
    $hit = null;
    $hitIdx = -1;
    foreach ($db['invites'] as $k => $v) {
        if (strtoupper(trim($v['code'] ?? '')) === $code) { $hit = $v; $hitIdx = $k; break; }
    }
    if ($hit === null) exit(json_encode(['code' => 0, 'msg' => '邀请码无效或已被删除']));
    if (!empty($hit['disabled'])) exit(json_encode(['code' => 0, 'msg' => '该邀请码已被停用']));
    if (!empty($hit['expire']) && time() > intval($hit['expire'])) exit(json_encode(['code' => 0, 'msg' => '该邀请码已过期']));
    $max = intval($hit['max'] ?? 0);
    if ($max > 0 && intval($hit['used'] ?? 0) >= $max) exit(json_encode(['code' => 0, 'msg' => '该邀请码使用次数已达上限']));

    $ti = -1;
    foreach ($db['users'] as $i => $u) {
        if ((string)$u['id'] === (string)($hit['uid'] ?? '')) { $ti = $i; break; }
    }
    if ($ti < 0) exit(json_encode(['code' => 0, 'msg' => '邀请码绑定的账号不存在，请联系管理员']));
    if (!empty($db['users'][$ti]['disabled'])) exit(json_encode(['code' => 0, 'msg' => '该账号已被停用']));

    $now = time();
    $db['users'][$ti]['online'] = true;
    $db['users'][$ti]['last_active'] = $now;
    $db['users'][$ti]['last_login'] = $now;
    $u = $db['users'][$ti];
    $_SESSION['user'] = [
        'id'         => $u['id'],
        'username'   => $u['username'],
        'is_admin'   => !empty($u['is_admin']),
        'vip_expire' => intval($u['vip_expire'] ?? 0)
    ];
    $db['invites'][$hitIdx]['used'] = intval($db['invites'][$hitIdx]['used'] ?? 0) + 1;
    $db['invites'][$hitIdx]['last_used'] = $now;
    $db['logs'][] = ['time' => $now, 'username' => $u['username'], 'action' => '上线', 'detail' => '邀请码登录 · IP ' . ipText()];
    @dt_log_push(['time' => $now, 'username' => $u['username'], 'action' => '上线', 'detail' => '邀请码登录 · IP ' . ipText()]);
    if (count($db['logs']) > $cfg['log_keep']) $db['logs'] = array_slice($db['logs'], -$cfg['log_keep']);
    saveDb($db, $cfg);

    $tips = ['建议设置专属密码，防止他人使用此账号'];
    if (empty($u['email'])) $tips[] = '建议绑定邮箱，以便接收验证码与找回账号';
    exit(json_encode(['code' => 1, 'msg' => '邀请码登录成功', 'username' => $u['username'], 'tips' => $tips]));
}

if ($act === 'login') {
  try {
    $user = trim($_POST['user'] ?? '');
    $pwd  = $_POST['pwd'] ?? '';
    $code = trim($_POST['code'] ?? '');
    $capToken = trim($_POST['captcha'] ?? '');
    if (!capOk($capToken, $cfg, $capMode, $db, 'login')) exit(json_encode(['code' => 0, 'msg' => '请先完成人机验证' ]));
    foreach ($db['users'] as &$u) {
        // 支持用户名或邮箱
        $match = ($u['username'] === $user) || (isset($u['email']) && $u['email'] === $user);
        if ($match) {
            if (!empty($u['disabled'])) exit(json_encode(['code' => 0, 'msg' => '账号已被停用']));
            // 邮箱人机验证：普通用户且已绑定邮箱时需要验证码；管理员/未绑定邮箱老用户免验证
            $email = $u['email'] ?? '';
            $needCode = ($email !== '' && empty($u['is_admin']) && sceneOn($db, 'login'));
            if ($needCode) {
                $key = 'mail_login_' . $email;
                if ($code === '' || !isset($_SESSION[$key]) || $_SESSION[$key] !== $code) {
                    exit(json_encode(['code' => 0, 'msg' => '邮箱验证码错误或已过期，请先获取验证码']));
                }
                unset($_SESSION[$key], $_SESSION[$key . '_t']);
            }
            if (checkPwd($pwd, $u['pwd'], $cfg['pwd_salt'])) {
                $u['online'] = true;
                $u['last_active'] = time();
                $u['last_login'] = time();
                $db['logs'][] = ['time' => time(), 'username' => $u['username'], 'action' => '上线', 'detail' => '密码登录 · IP ' . ipText()];
                @dt_log_push(['time' => time(), 'username' => $u['username'], 'action' => '上线', 'detail' => '密码登录 · IP ' . ipText()]);
                if (count($db['logs']) > $cfg['log_keep']) $db['logs'] = array_slice($db['logs'], -$cfg['log_keep']);
                saveDb($db, $cfg);
                $_SESSION['user'] = [
                    'id'         => $u['id'],
                    'username'   => $u['username'],
                    'is_admin'   => !empty($u['is_admin']),
                    'vip_expire' => intval($u['vip_expire'] ?? 0)
                ];
                // 免登录偏好：勾选则发 30 天持久 Cookie，否则会话级（关浏览器即失效）
                $remember = !empty($_POST['remember']);
                $_SESSION['device_type'] = $remember ? 'private' : 'public';
                @session_regenerate_id(true);   // 登录成功后换新会话 ID，防会话固定
                $ckp = session_get_cookie_params();
                setcookie(session_name(), session_id(), [
                    'expires'  => $remember ? time() + 30 * 86400 : 0,
                    'path'     => $ckp['path'] ?: '/',
                    'httponly' => true,
                    'secure'   => !empty($_SERVER['HTTPS']),
                    'samesite' => 'Lax',
                ]);
                @dt_notify('login', '有人登录了网盘：' . $u['username'] . "\n" . '时间：' . date('Y-m-d H:i:s'));
                exit(json_encode(['code' => 1, 'msg' => '登录成功']));
            } else {
                exit(json_encode(['code' => 0, 'msg' => '账号或密码错误']));
            }
        }
    }
    exit(json_encode(['code' => 0, 'msg' => '账号或密码错误']));
  } catch (\Throwable $e) {
    exit(json_encode(['code' => 0, 'msg' => '服务器异常，请稍后再试']));
  }
}

// ================= 找回账号 =================
if ($act === 'forgot') {
    $email = trim($_POST['email'] ?? '');
    $code  = trim($_POST['code'] ?? '');
    if (!sceneOn($db, 'forgot')) exit(json_encode(['code' => 0, 'msg' => '邮箱验证码功能已关闭']));
    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) exit(json_encode(['code' => 0, 'msg' => '邮箱格式不正确']));
    if ($code === '') exit(json_encode(['code' => 0, 'msg' => '请输入邮箱验证码']));
    $key = 'mail_forgot_' . $email;
    if (!isset($_SESSION[$key]) || $_SESSION[$key] !== $code) exit(json_encode(['code' => 0, 'msg' => '验证码错误或已过期']));
    unset($_SESSION[$key], $_SESSION[$key . '_t']);
    $names = [];
    foreach ($db['users'] as $u) {
        if (isset($u['email']) && $u['email'] === $email) $names[] = $u['username'];
    }
    if (empty($names)) exit(json_encode(['code' => 0, 'msg' => '该邮箱未注册']));
    $db['logs'][] = ['time' => time(), 'username' => 'SYSTEM', 'action' => '找回账号', 'detail' => $email];
    @dt_log_push(['time' => time(), 'username' => 'SYSTEM', 'action' => '找回账号', 'detail' => $email]);
    if (count($db['logs']) > $cfg['log_keep']) $db['logs'] = array_slice($db['logs'], -$cfg['log_keep']);
    saveDb($db, $cfg);
    exit(json_encode(['code' => 1, 'usernames' => $names, 'msg' => '找回成功，以下是该邮箱绑定的账号']));
}

// ================= 绑定邮箱 =================
if ($act === 'bind_email') {
    if (!isset($_SESSION['user'])) exit(json_encode(['code' => 0, 'msg' => '请先登录']));
    if (!mailEnabled($db)) exit(json_encode(['code' => 0, 'msg' => '邮箱验证码功能已关闭']));
    $email = trim($_POST['email'] ?? '');
    $code  = trim($_POST['code'] ?? '');
    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) exit(json_encode(['code' => 0, 'msg' => '邮箱格式不正确']));
    if ($code === '') exit(json_encode(['code' => 0, 'msg' => '请输入邮箱验证码']));
    // 邮箱不能已被其他账号绑定
    foreach ($db['users'] as $u) {
        if (isset($u['email']) && $u['email'] === $email && $u['id'] != $_SESSION['user']['id']) {
            exit(json_encode(['code' => 0, 'msg' => '该邮箱已被其他账号绑定']));
        }
    }
    $key = 'mail_bind_' . $email;
    if (!isset($_SESSION[$key]) || $_SESSION[$key] !== $code) exit(json_encode(['code' => 0, 'msg' => '验证码错误或已过期']));
    unset($_SESSION[$key], $_SESSION[$key . '_t']);
    $uid = $_SESSION['user']['id'];
    foreach ($db['users'] as &$u) if ($u['id'] == $uid) $u['email'] = $email;
    $db['logs'][] = ['time' => time(), 'username' => $_SESSION['user']['username'], 'action' => '绑定邮箱', 'detail' => $email];
    @dt_log_push(['time' => time(), 'username' => $_SESSION['user']['username'], 'action' => '绑定邮箱', 'detail' => $email]);
    if (count($db['logs']) > $cfg['log_keep']) $db['logs'] = array_slice($db['logs'], -$cfg['log_keep']);
    saveDb($db, $cfg);
    exit(json_encode(['code' => 1, 'msg' => '邮箱绑定成功']));
}

// ================= 实名认证（可选，不强制） =================
if ($act === 'verify_realname') {
    if (!isset($_SESSION['user'])) exit(json_encode(['code' => 0, 'msg' => '请先登录']));
    $realname = trim($_POST['realname'] ?? '');
    $idcard   = strtoupper(trim($_POST['idcard'] ?? ''));
    $hanCount = preg_match_all('/[\x{4e00}-\x{9fa5}·]/u', $realname, $m);
    if ($hanCount < 2 || $hanCount > 6) exit(json_encode(['code' => 0, 'msg' => '姓名长度为 2-6 个字']));
    if (!preg_match('/^\d{17}[\dX]$/', $idcard)) exit(json_encode(['code' => 0, 'msg' => '身份证号格式不正确']));
    // 一证一号：已被其他账号绑定则拒绝
    foreach ($db['users'] as $u) {
        if (!empty($u['idcard']) && $u['idcard'] === $idcard && $u['id'] != $_SESSION['user']['id']) {
            exit(json_encode(['code' => 0, 'msg' => '该身份证已绑定其他账号']));
        }
    }
    // 调第三方身份证核验接口
    $api = 'https://api.528sq.cn/api/sfzcx.php?number=' . urlencode($idcard);
    $resp = '';
    if (function_exists('curl_init')) {
        $ch = curl_init($api);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => 8,
            CURLOPT_CONNECTTIMEOUT => 5,
            CURLOPT_SSL_VERIFYPEER => false,
        ]);
        $resp = curl_exec($ch);
        curl_close($ch);
    } else {
        $ctx = stream_context_create(['ssl' => ['verify_peer' => false, 'verify_peer_name' => false]]);
        $resp = @file_get_contents($api, false, $ctx);
    }
    $r = json_decode($resp, true);
    if (!is_array($r) || intval($r['code'] ?? -1) !== 1) {
        exit(json_encode(['code' => 0, 'msg' => '身份证号未通过核验，请检查后重试']));
    }
    $info = [
        'gender'   => $r['gender'] ?? '',
        'birthday' => $r['birthday'] ?? '',
        'age'      => $r['age'] ?? '',
        'adult'    => $r['adult'] ?? '',
        'addr'     => $r['addr'] ?? '',
        'zodiac'   => $r['zodiac'] ?? '',
        'starsign' => $r['starsign'] ?? '',
    ];
    $uid = $_SESSION['user']['id'];
    foreach ($db['users'] as &$u) {
        if ($u['id'] == $uid) {
            $u['realname']      = $realname;
            $u['idcard']        = $idcard;
            $u['real_verified'] = true;
            $u['real_at']       = time();
            $u['realinfo']      = $info;
        }
    }
    unset($u);
    $db['logs'][] = ['time' => time(), 'username' => $_SESSION['user']['username'], 'action' => '实名认证', 'detail' => $realname];
    @dt_log_push(['time' => time(), 'username' => $_SESSION['user']['username'], 'action' => '实名认证', 'detail' => $realname]);
    if (count($db['logs']) > $cfg['log_keep']) $db['logs'] = array_slice($db['logs'], -$cfg['log_keep']);
    saveDb($db, $cfg);
    exit(json_encode(['code' => 1, 'msg' => '实名认证通过', 'info' => $info]));
}

// ================= 退出 =================
if ($act === 'logout') {
    if (isset($_SESSION['user'])) {
        $id = $_SESSION['user']['id'];
        foreach ($db['users'] as &$u) {
            if ($u['id'] == $id) {
                $online = intval($u['last_login'] ?? 0) ? time() - intval($u['last_login']) : 0;
                $db['logs'][] = ['time' => time(), 'username' => $u['username'], 'action' => '下线', 'detail' => '主动退出 · 在线 ' . durText($online) . ' · IP ' . ipText()];
                @dt_log_push(['time' => time(), 'username' => $u['username'], 'action' => '下线', 'detail' => '主动退出 · 在线 ' . durText($online) . ' · IP ' . ipText()]);
                $u['online'] = false;
                $u['last_active'] = 0;
            }
        }
        unset($u);
        if (count($db['logs']) > $cfg['log_keep']) $db['logs'] = array_slice($db['logs'], -$cfg['log_keep']);
        saveDb($db, $cfg);
    }
    unset($_SESSION['user']);
    unset($_SESSION['device_type']);
    // 主动退出：连同「30 天免登录」的持久 Cookie 一起清掉
    $_SESSION = [];
    if (ini_get('session.use_cookies')) {
        $p = session_get_cookie_params();
        setcookie(session_name(), '', time() - 42000, $p['path'] ?: '/', $p['domain'] ?? '', !empty($_SERVER['HTTPS']), true);
    }
    @session_destroy();
    exit(json_encode(['code' => 1, 'msg' => '已退出']));
}

// ================= 心跳（刷新在线时间） =================
if ($act === 'ping') {
    if (isset($_SESSION['user'])) {
        $id = $_SESSION['user']['id'];
        foreach ($db['users'] as &$u) if ($u['id'] == $id) { $u['online'] = true; $u['last_active'] = time(); }
        saveDb($db, $cfg);
        exit(json_encode(['code' => 1]));
    }
    exit(json_encode(['code' => 0]));
}

// ================= 修改密码 =================
if ($act === 'change_pwd') {
    if (!isset($_SESSION['user'])) exit(json_encode(['code' => 0, 'msg' => '请先登录']));
    $old = $_POST['old'] ?? '';
    $new = $_POST['new'] ?? '';
    if ($new === '' || strlen($new) < 6) exit(json_encode(['code' => 0, 'msg' => '新密码至少6位']));
    foreach ($db['users'] as &$u) {
        if ($u['id'] == $_SESSION['user']['id']) {
            if (!checkPwd($old, $u['pwd'], $cfg['pwd_salt'])) exit(json_encode(['code' => 0, 'msg' => '原密码错误']));
            // 改密邮箱二次验证（开启该场景且已绑邮箱时要求）
            $email = $u['email'] ?? '';
            if (sceneOn($db, 'change_pwd') && $email !== '') {
                $code = trim($_POST['code'] ?? '');
                $key = 'mail_chgpwd_' . $email;
                if ($code === '' || !isset($_SESSION[$key]) || $_SESSION[$key] !== $code) exit(json_encode(['code' => 0, 'msg' => '邮箱验证码错误或已过期，请先获取验证码']));
                unset($_SESSION[$key], $_SESSION[$key . '_t']);
            }
            $u['pwd'] = hashPwd($new, $cfg['pwd_salt']);
            $db['logs'][] = ['time' => time(), 'username' => $u['username'], 'action' => '修改密码', 'detail' => ''];
            @dt_log_push(['time' => time(), 'username' => $u['username'], 'action' => '修改密码', 'detail' => '']);
            if (count($db['logs']) > $cfg['log_keep']) $db['logs'] = array_slice($db['logs'], -$cfg['log_keep']);
            saveDb($db, $cfg);
            exit(json_encode(['code' => 1, 'msg' => '密码已修改，请重新登录']));
        }
    }
    exit(json_encode(['code' => 0, 'msg' => '账号不存在']));
}

// ================= 注销账号（删除自己） =================
if ($act === 'delete_account') {
    if (!isset($_SESSION['user'])) exit(json_encode(['code' => 0, 'msg' => '请先登录']));
    $uid = $_SESSION['user']['id'];
    $pwd = $_POST['pwd'] ?? '';
    $uname = '';
    $found = false;
    foreach ($db['users'] as $k => $u) {
        if ($u['id'] == $uid) {
            if (!empty($u['is_admin'])) exit(json_encode(['code' => 0, 'msg' => '管理员账号不能自助注销，请联系其他管理员']));
            if (!checkPwd($pwd, $u['pwd'], $cfg['pwd_salt'])) exit(json_encode(['code' => 0, 'msg' => '密码错误']));
            // 注销邮箱二次验证（开启该场景且已绑邮箱时要求）
            $email = $u['email'] ?? '';
            if (sceneOn($db, 'delete_account') && $email !== '') {
                $code = trim($_POST['code'] ?? '');
                $key = 'mail_delacc_' . $email;
                if ($code === '' || !isset($_SESSION[$key]) || $_SESSION[$key] !== $code) exit(json_encode(['code' => 0, 'msg' => '邮箱验证码错误或已过期，请先获取验证码']));
                unset($_SESSION[$key], $_SESSION[$key . '_t']);
            }
            $uname = $u['username'];
            unset($db['users'][$k]);
            $found = true;
            break;
        }
    }
    if (!$found) exit(json_encode(['code' => 0, 'msg' => '账号不存在']));
    $db['users'] = array_values($db['users']);
    // 删除该用户全部文件与文件夹（物理删除）
    foreach ($db['files'] as $k => $f) {
        if (($f['uid'] ?? '') == $uid) { @unlink($cfg['storage_path'] . $f['sname']); unset($db['files'][$k]); }
    }
    $db['files'] = array_values($db['files']);
    foreach ($db['folders'] as $k => $fd) if (($fd['uid'] ?? '') == $uid) unset($db['folders'][$k]);
    $db['folders'] = array_values($db['folders']);
    $db['logs'][] = ['time' => time(), 'username' => $uname, 'action' => '注销账号', 'detail' => '注销并删除全部文件'];
    @dt_log_push(['time' => time(), 'username' => $uname, 'action' => '注销账号', 'detail' => '注销并删除全部文件']);
    if (count($db['logs']) > $cfg['log_keep']) $db['logs'] = array_slice($db['logs'], -$cfg['log_keep']);
    saveDb($db, $cfg);
    unset($_SESSION['user']);
    exit(json_encode(['code' => 1, 'msg' => '账号已注销，所有文件已删除']));
}

// ================= 当前登录用户信息 =================
if ($act === 'whoami') {
    if (!isset($_SESSION['user'])) exit(json_encode(['code' => 0, 'msg' => '未登录']));
    $email = null;
    $realname = null;
    $realVerified = false;
    $realinfo = null;
    foreach ($db['users'] as $u) {
        if ($u['id'] == $_SESSION['user']['id']) {
            $email = $u['email'] ?? null;
            $realname = $u['realname'] ?? null;
            $realVerified = !empty($u['real_verified']);
            $realinfo = $u['realinfo'] ?? null;
            break;
        }
    }
    exit(json_encode([
        'code' => 1,
        'username' => $_SESSION['user']['username'],
        'is_admin' => (function() use ($db) {
            $sid = $_SESSION['user']['id'] ?? '';
            foreach ($db['users'] as $u2) if ((string)$u2['id'] === (string)$sid) return !empty($u2['is_admin']);
            return false;
        })(),
        'is_super' => (function() use ($db) {
            $sid = $_SESSION['user']['id'] ?? '';
            foreach ($db['users'] as $u2) if ((string)$u2['id'] === (string)$sid) return !empty($u2['super']) || ($u2['username'] ?? '') === 'Mty';
            return false;
        })(),
        'vip_expire' => intval($_SESSION['user']['vip_expire']),
        'email' => $email,
        'realname' => $realname,
        'real_verified' => $realVerified,
        'realinfo' => $realinfo
    ]));
}

// ================= 邮箱验证码状态（前端据此隐藏/显示邮箱验证码） =================
if ($act === 'mail_status') {
    exit(json_encode(['code' => 1, 'enabled' => mailEnabled($db), 'scenes' => sceneList($db)]));
}

// ================= 兑换码兑换VIP =================
if ($act === 'exchange_code') {
    if (!isset($_SESSION['user'])) exit(json_encode(['code' => 0, 'msg' => '请先登录']));
    $inputCode = strtoupper(trim($_POST['code'] ?? ''));
    if ($inputCode === '') exit(json_encode(['code' => 0, 'msg' => '兑换码不能为空']));
    $now = time();
    $findIdx = -1;
    $target = null;
    foreach ($db['codes'] as $idx => $c) {
        if ($c['code'] === $inputCode) { $findIdx = $idx; $target = $c; break; }
    }
    if ($findIdx === -1) exit(json_encode(['code' => 0, 'msg' => '兑换码不存在']));
    if ($target['expire'] != 0 && $now > $target['expire']) exit(json_encode(['code' => 0, 'msg' => '兑换码已过期']));
    if (intval($target['remain']) <= 0) exit(json_encode(['code' => 0, 'msg' => '兑换码使用次数已用完']));
    $uid = $_SESSION['user']['id'];
    // 同一兑换码同一用户只能兑换一次
    $usedBy = $target['used_by'] ?? [];
    if (in_array($uid, $usedBy)) exit(json_encode(['code' => 0, 'msg' => '该兑换码已被你使用过，不能重复兑换']));

    $addTime = 0;
    $type    = $target['card_type'] ?? 'month';
    if ($type === 'day')     $addTime = 1 * 86400;
    elseif ($type === 'month') $addTime = 30 * 86400;
    elseif ($type === 'year')  $addTime = 365 * 86400;
    elseif ($type === 'forever') $addTime = -1;

    $uid = $_SESSION['user']['id'];
    $uname = $_SESSION['user']['username'];
    foreach ($db['users'] as &$u) {
        if ($u['id'] == $uid) {
            if ($addTime === -1) {
                $u['vip_expire'] = 9999999999;
            } else {
                if ($u['vip_expire'] > $now) $u['vip_expire'] += $addTime;
                else $u['vip_expire'] = $now + $addTime;
            }
            $_SESSION['user']['vip_expire'] = $u['vip_expire'];
        }
    }
    $db['codes'][$findIdx]['remain'] -= 1;
    $db['codes'][$findIdx]['used_by'] = $usedBy;
    $db['codes'][$findIdx]['used_by'][] = $uid;
    $db['logs'][] = ['time' => $now, 'username' => $uname, 'action' => '兑换VIP', 'detail' => '码:' . $inputCode . ' 类型:' . $type];
    @dt_log_push(['time' => $now, 'username' => $uname, 'action' => '兑换VIP', 'detail' => '码:' . $inputCode . ' 类型:' . $type]);
    if (count($db['logs']) > $cfg['log_keep']) $db['logs'] = array_slice($db['logs'], -$cfg['log_keep']);
    saveDb($db, $cfg);
    $typeText = ['day'=>'天卡','month'=>'月卡','year'=>'年卡','forever'=>'永久卡'];
    exit(json_encode(['code' => 1, 'msg' => '兑换成功！获得' . ($typeText[$type] ?? $type)]));
}

exit(json_encode(['code' => 0, 'msg' => '未知操作']));
