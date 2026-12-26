<?php
// ==========================================
// 管理员接口：统计/用户/审核/置顶/通知/网盘名/兑换码/清空回收站/日志
// 仅超级管理员（is_admin=true）可用
// ==========================================
ini_set('session.gc_maxlifetime', 2592000);
session_start();
header("Content-Type:application/json;charset=utf-8");

@require_once __DIR__ . '/dt-lib.php';   // 钉钉日志同步
$cfg = require __DIR__ . '/config.php';
$db  = json_decode(file_get_contents($cfg['db_file']), true);

$act = $_POST['act'] ?? $_GET['act'] ?? '';

function saveDb($db, $cfg) {
    file_put_contents($cfg['db_file'], json_encode($db, JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT));
}
function isAdmin() {
    global $db;
    if (!isset($_SESSION['user'])) return false;
    $sid = (string)($_SESSION['user']['id'] ?? '');
    foreach ($db['users'] as $u) {
        if ((string)$u['id'] === $sid) return !empty($u['is_admin']);
    }
    return false;
}
function isSuper() {
    global $db;
    if (!isset($_SESSION['user'])) return false;
    $sid = (string)($_SESSION['user']['id'] ?? '');
    foreach ($db['users'] as $u) {
        if ((string)$u['id'] === $sid) return !empty($u['super']) || $u['username'] === 'Mty';
    }
    return false;
}
if (!isAdmin()) exit(json_encode(['code' => 0, 'msg' => '无管理员权限']));
// 管理后台二级密码：打开后台与所有查看/更改操作都需输入
$adminPwd = trim($_POST['admin_pwd'] ?? $_GET['admin_pwd'] ?? '');
if ($adminPwd !== ($cfg['admin_pwd'] ?? '141130')) exit(json_encode(['code' => 0, 'msg' => '管理密码错误']));

// ============ 副管理员权限体系 ============
// 权限项（主管理员全部拥有且不可被修改；副管理员按主管理员勾选生效）
$PERM_DEFS = [
    'user'   => '用户管理（查看/停用/删除用户、解除实名）',
    'file'   => '文件审核 · 置顶 · 删除 · 回收站',
    'site'   => '网站审核 · 置顶 · 删除',
    'report' => '举报处理',
    'notice' => '发布全站通知',
    'invite' => '邀请码管理',
    'code'   => '兑换码管理',
    'mail'   => '站点设置（站点名/邮箱/管理密码）',
    'log'    => '操作日志查看与清空',
    'perm'   => '分配副管理员权限'   // 仅主管理员，不对外授予
];
function curUserRec() {
    global $db;
    if (!isset($_SESSION['user'])) return null;
    $sid = (string)($_SESSION['user']['id'] ?? '');
    foreach ($db['users'] as $u) if ((string)$u['id'] === $sid) return $u;
    return null;
}
function isSuperRec() {
    $u = curUserRec();
    if (!$u) return false;
    return !empty($u['super']) || ($u['username'] ?? '') === 'Mty';
}
// 当前管理员拥有的权限列表
function myPerms() {
    global $PERM_DEFS;
    $u = curUserRec();
    if (!$u) return [];
    if (!empty($u['super']) || ($u['username'] ?? '') === 'Mty') return array_keys($PERM_DEFS);
    // 历史副管理员（没有 admin_perms 字段）：默认给全套功能，避免升级后突然失去全部权限
    if (!array_key_exists('admin_perms', $u)) return array_values(array_diff(array_keys($PERM_DEFS), ['perm']));
    $p = $u['admin_perms'] ?? [];
    if (!is_array($p)) $p = json_decode((string)$p, true);
    if (!is_array($p)) $p = [];
    // 只保留合法权限项，且永不含 perm（分配权限仅主管理员）
    $out = [];
    foreach ($p as $k) if (isset($PERM_DEFS[$k]) && $k !== 'perm') $out[] = $k;
    return array_values(array_unique($out));
}
function can($k) { return in_array($k, myPerms(), true); }
function needPerm($k) {
    if (!can($k)) exit(json_encode(['code' => 0, 'msg' => '你没有该功能的权限，请联系主管理员开启']));
}
// 动作 => 所需权限（未列出的动作不校验，例如 stats）
$ACT_PERM = [
    'userlist' => 'user', 'toggle_disable' => 'user', 'unbind_realname' => 'user',
    'del_user' => 'user', 'set_admin' => 'perm', 'set_perms' => 'perm',
    'fileaudit' => 'file', 'pass_audit' => 'file', 'toggle_top' => 'file',
    'del_file' => 'file', 'clean_recycle' => 'file', 'all_folder' => 'file', 'admin_folder_del' => 'file',
    'site_admin_list' => 'site', 'site_pass_audit' => 'site', 'site_toggle_top' => 'site', 'site_admin_del' => 'site',
    'report_list' => 'report', 'report_action' => 'report',
    'message_list' => 'report', 'message_reply' => 'report',
    'add_notice' => 'notice', 'notice_list' => 'notice',
    'invite_create' => 'invite', 'invite_list' => 'invite', 'invite_toggle' => 'invite', 'invite_del' => 'invite',
    'gen_code' => 'code', 'code_list' => 'code', 'del_code' => 'code',
    'set_site_name' => 'mail', 'get_mail_settings' => 'mail', 'save_mail_settings' => 'mail',
    'test_mail' => 'mail', 'change_admin_pwd' => 'mail',
    'get_captcha_settings' => 'mail', 'save_captcha_settings' => 'mail',
    'log_list' => 'log', 'log_clear' => 'log'
];
if (isset($ACT_PERM[$act])) needPerm($ACT_PERM[$act]);
function logit($db, $cfg, $uname, $action, $detail = '') {
    $entry = ['time' => time(), 'username' => $uname, 'action' => $action, 'detail' => $detail];
    $db['logs'][] = $entry;
    if (count($db['logs']) > $cfg['log_keep']) $db['logs'] = array_slice($db['logs'], -$cfg['log_keep']);
    if (function_exists('dt_log_push')) @dt_log_push($entry);   // 同步到钉钉
    return $db;
}

// ============ 站点统计 ============
// 主机可能禁用 disk_total_space/disk_free_space（PHP 8 下未定义函数是 Error，@ 压不住），做容错
function adminDiskStat() {
    $root = __DIR__;
    $t = 0; $f = 0;
    if (function_exists('disk_total_space') && function_exists('disk_free_space')) {
        $t = @disk_total_space($root);
        $f = @disk_free_space($root);
    }
    if (!$t || !$f) {
        $t = 10 * 1024 * 1024 * 1024;   // 站点配额 10GB
        $used = 0;
        $stack = [$root];
        while ($stack) {
            $d = array_pop($stack);
            $h = @opendir($d);
            if (!$h) continue;
            while (($e = readdir($h)) !== false) {
                if ($e === '.' || $e === '..') continue;
                $fp = $d . '/' . $e;
                if (is_dir($fp)) $stack[] = $fp;
                else $used += @filesize($fp);
            }
            @closedir($h);
        }
        $f = max(0, $t - $used);
    }
    return ['total' => $t, 'free' => $f, 'per' => $t > 0 ? round(($t - $f) / $t * 100, 2) : 0];
}

if ($act === 'stats') {
    $totalUser = count($db['users']);
    $online = 0;
    $onlineList = [];
    $onlineWindow = time() - 300; // 5分钟内活跃算在线
    foreach ($db['users'] as $u) {
        $la = intval($u['last_active'] ?? 0);
        if (!empty($u['online']) && $la > $onlineWindow) {
            $online++;
            $ago = time() - $la;
            $onlineList[] = [
                'username' => (string)($u['username'] ?? ''),
                'ago' => $ago < 60 ? '刚刚' : ($ago < 3600 ? floor($ago / 60) . ' 分钟' : floor($ago / 3600) . ' 小时'),
            ];
        }
    }
    $ds = adminDiskStat();
    $diskPer = $ds['per'];
    $siteName = $db['settings']['site_name'] ?? $cfg['site_name'];
    echo json_encode([
        'code' => 1,
        'totalUser' => $totalUser,
        'onlineUser' => $online,
        'onlineList' => $onlineList,
        'diskPer' => $diskPer,
        'totalFiles' => count($db['files']),
        'siteName' => $siteName,
        'is_super' => isSuperRec(),
        'perms' => myPerms()
    ]);
    exit;
}

// ============ 我的权限（前端据此隐藏无权限模块） ============
if ($act === 'my_perms') {
    echo json_encode([
        'code' => 1,
        'is_super' => isSuperRec(),
        'perms' => myPerms(),
        'defs' => $PERM_DEFS
    ]);
    exit;
}

// ============ 举报队列 ============
if ($act === 'report_list') {
    $out = [];
    foreach ($db['reports'] as $r) {
        $share = null;
        foreach ($db['shares'] as $sh) if ($sh['id'] == $r['share_id']) { $share = $sh; break; }
        $fname = '';
        if ($share) { foreach ($db['files'] as $f) if ($f['id'] == $share['file_id']) { $fname = $f['name']; break; } }
        $out[] = [
            'id' => $r['id'], 'share_id' => $r['share_id'], 'file_name' => $fname,
            'reason' => $r['reason'], 'detail' => $r['detail'], 'contact' => $r['contact'],
            'status' => $r['status'], 'action' => $r['action'] ?? '', 'note' => $r['note'] ?? '',
            'reporter' => $r['reporter'], 'created' => $r['created'],
        ];
    }
    usort($out, fn($a, $b) => $b['created'] - $a['created']);
    echo json_encode($out);
    exit;
}
if ($act === 'report_action') {
    $rid = trim($_POST['id'] ?? '');
    $action = $_POST['action'] ?? ''; // 下架链接 / 封禁用户 / 忽略举报
    $note = trim($_POST['note'] ?? '');
    $done = false;
    foreach ($db['reports'] as &$r) {
        if ($r['id'] == $rid) {
            if ($action === '下架链接') {
                foreach ($db['shares'] as &$sh) if ($sh['id'] == $r['share_id']) { $sh['disabled'] = 1; }
                unset($sh);
                $r['status'] = '已处理';
                $r['action'] = '下架链接';
            } elseif ($action === '封禁用户') {
                $share = null;
                foreach ($db['shares'] as $sh) if ($sh['id'] == $r['share_id']) { $share = $sh; break; }
                if ($share) {
                    foreach ($db['users'] as &$u) if ((string)$u['id'] === (string)$share['uid'] && ($u['username'] ?? '') !== 'Mty' && empty($u['super'])) { $u['disabled'] = 1; $u['is_admin'] = 0; }
                    unset($u);
                }
                foreach ($db['shares'] as &$sh) if ($sh['id'] == $r['share_id']) { $sh['disabled'] = 1; }
                unset($sh);
                $r['status'] = '已处理';
                $r['action'] = '封禁用户';
            } elseif ($action === '忽略举报') {
                $r['status'] = '已驳回';
                $r['action'] = '忽略举报';
            } else {
                exit(json_encode(['code' => 0, 'msg' => '无效操作']));
            }
            $r['note'] = $note;
            $done = true;
            break;
        }
    }
    unset($r);
    if (!$done) exit(json_encode(['code' => 0, 'msg' => '举报不存在']));
    saveDb($db, $cfg);
    exit(json_encode(['code' => 1, 'msg' => '已' . $action]));
}

// ============ 客服留言工单 ============
if ($act === 'message_list') {
    $out = [];
    foreach ($db['messages'] ?? [] as $m) {
        $out[] = [
            'id'       => $m['id'],
            'key'      => $m['key'] ?? '',
            'time'     => $m['time'],
            'username' => $m['username'] ?? '',
            'contact'  => $m['contact'] ?? '',
            'content'  => $m['content'] ?? '',
            'status'   => $m['status'] ?? '待处理',
            'reply'    => $m['reply'] ?? '',
            'ip'       => $m['ip'] ?? '',
            'history'  => $m['history'] ?? []
        ];
    }
    usort($out, fn($a, $b) => $b['time'] - $a['time']);
    echo json_encode($out);
    exit;
}
if ($act === 'message_reply') {
    $mid   = trim($_POST['id'] ?? '');
    $reply = trim($_POST['reply'] ?? '');
    $done  = false;
    foreach ($db['messages'] as &$m) {
        if ($m['id'] == $mid) {
            $m['reply'] = $reply;
            $m['status'] = $reply === '' ? '待处理' : '已回复';
            $done = true;
            break;
        }
    }
    unset($m);
    if (!$done) exit(json_encode(['code' => 0, 'msg' => '留言不存在']));
    saveDb($db, $cfg);
    exit(json_encode(['code' => 1, 'msg' => '回复已保存']));
}

// ============ 修改管理密码（需输入原密码） ============
if ($act === 'change_admin_pwd') {
    $newPwd = trim($_POST['new_pwd'] ?? '');
    if (strlen($newPwd) < 6) exit(json_encode(['code' => 0, 'msg' => '新密码至少 6 位']));
    $oldVal = $cfg['admin_pwd'] ?? '141130';
    if ($newPwd === $oldVal) exit(json_encode(['code' => 0, 'msg' => '新密码不能与原密码相同']));
    $cfgFile = __DIR__ . '/config.php';
    $src = @file_get_contents($cfgFile);
    if ($src === false) exit(json_encode(['code' => 0, 'msg' => '读取配置文件失败']));
    // 只替换 admin_pwd 的值，其余配置保持不动
    $newSrc = str_replace("'admin_pwd' => '" . $oldVal . "',", "'admin_pwd' => '" . $newPwd . "',", $src);
    if ($newSrc === $src) {
        // 兜底：正则替换
        $newSrc = preg_replace_callback("/('admin_pwd'\s*=>\s*')[^']*(')/", function($m) use ($newPwd) {
            return $m[1] . $newPwd . $m[2];
        }, $src);
    }
    if (@file_put_contents($cfgFile, $newSrc) === false) exit(json_encode(['code' => 0, 'msg' => '写入配置文件失败']));
    $db = logit($db, $cfg, $_SESSION['user']['username'], '修改管理密码');
    saveDb($db, $cfg);
    exit(json_encode(['code' => 1, 'msg' => '管理密码已修改']));
}

// ============ 修改网盘名称 ============
if ($act === 'set_site_name') {
    $name = trim($_POST['name'] ?? '');
    if ($name === '') exit(json_encode(['code' => 0, 'msg' => '名称不能为空']));
    $db['settings']['site_name'] = $name;
    $db = logit($db, $cfg, $_SESSION['user']['username'], '修改网盘名称', $name);
    saveDb($db, $cfg);
    exit(json_encode(['code' => 1, 'msg' => '保存成功']));
}

// ============ 邮箱验证码设置（开关 + SMTP 邮箱/授权码） ============
if ($act === 'get_mail_settings') {
    $s = $db['settings']['smtp'] ?? [];
    $defaults = ['register' => true, 'login' => true, 'forgot' => true, 'change_pwd' => false, 'delete_account' => false];
    $sc = $db['settings']['mail_scene'] ?? [];
    $scenes = [];
    foreach ($defaults as $k => $def) $scenes[$k] = array_key_exists($k, $sc) ? !empty($sc[$k]) : $def;
    exit(json_encode([
        'code' => 1,
        'enabled' => !empty($db['settings']['mail_enabled']),
        'scenes' => $scenes,
        'smtp' => [
            'host'     => $s['host'] ?? '',
            'port'     => $s['port'] ?? 465,
            'user'     => $s['user'] ?? '',
            'pass'     => $s['pass'] ?? '',
            'from'     => $s['from'] ?? '',
            'fromname' => $s['fromname'] ?? '我的世界网盘'
        ]
    ]));
}
if ($act === 'save_mail_settings') {
    $enabled = !empty($_POST['enabled']);
    $sceneKeys = ['register', 'login', 'forgot', 'change_pwd', 'delete_account'];
    $scenes = [];
    foreach ($sceneKeys as $k) $scenes[$k] = !empty($_POST['scene_' . $k]);
    $smtp = [
        'host'     => trim($_POST['smtp_host'] ?? ''),
        'port'     => intval($_POST['smtp_port'] ?? 465),
        'user'     => trim($_POST['smtp_user'] ?? ''),
        'pass'     => trim($_POST['smtp_pass'] ?? ''),
        'from'     => trim($_POST['smtp_from'] ?? ''),
        'fromname' => trim($_POST['smtp_fromname'] ?? '') ?: '我的世界网盘'
    ];
    if ($enabled && empty($smtp['user'])) exit(json_encode(['code' => 0, 'msg' => '开启邮箱验证码前请先填写SMTP邮箱']));
    if ($enabled && empty($smtp['host'])) $smtp['host'] = 'smtp.qq.com';
    if (empty($smtp['from'])) $smtp['from'] = $smtp['user'];
    $db['settings']['mail_enabled'] = $enabled;
    $db['settings']['mail_scene'] = $scenes;
    $db['settings']['smtp'] = $smtp;
    $db = logit($db, $cfg, $_SESSION['user']['username'], $enabled ? '开启邮箱验证码' : '关闭邮箱验证码', $smtp['user']);
    saveDb($db, $cfg);
    exit(json_encode(['code' => 1, 'msg' => '保存成功']));
}

// ============ 人机验证方式（CF / 思忆云 / 关闭） ============
if ($act === 'get_captcha_settings') {
    $m = (string)($db['settings']['captcha_mode'] ?? ($cfg['captcha_mode'] ?? 'cf'));
    if (!in_array($m, ['cf', 'siyi', 'off'], true)) $m = 'cf';
    $keys = ['login', 'register', 'forgot', 'account', 'send_code', 'support'];
    $raw = $db['settings']['captcha_scene'] ?? null;
    $scenes = [];
    foreach ($keys as $k) $scenes[$k] = is_array($raw) ? (int)!empty($raw[$k]) : 1;
    exit(json_encode([
        'code'    => 1,
        'mode'    => $m,
        'scenes'  => $scenes,
        'cf_ready' => !empty($cfg['cf_secret']) && !empty($cfg['cf_sitekey']),
        'siyi_ready' => !empty($cfg['verify_key']) && !empty($cfg['verify_url']),
    ], JSON_UNESCAPED_UNICODE));
}
if ($act === 'save_captcha_settings') {
    $m = (string)($_POST['mode'] ?? '');
    if (!in_array($m, ['cf', 'siyi', 'off'], true)) exit(json_encode(['code' => 0, 'msg' => '验证方式不合法']));
    if ($m === 'cf' && (empty($cfg['cf_secret']) || empty($cfg['cf_sitekey']))) {
        exit(json_encode(['code' => 0, 'msg' => 'Cloudflare 密钥未配置，无法启用；可选思忆云或关闭']));
    }
    $db['settings']['captcha_mode'] = $m;
    // 场景开关
    $keys = ['login', 'register', 'forgot', 'account', 'send_code', 'support'];
    $scenes = [];
    foreach ($keys as $k) $scenes[$k] = !empty($_POST['scene_' . $k]);
    $db['settings']['captcha_scene'] = $scenes;
    $label = ['cf' => 'Cloudflare Turnstile', 'siyi' => '思忆云拼图/滑块', 'off' => '关闭人机验证'][$m];
    $on = [];
    $nameMap = ['login' => '登录', 'register' => '注册', 'forgot' => '找回', 'account' => '改密注销绑定', 'send_code' => '其他发码', 'support' => '留言'];
    foreach ($scenes as $k => $v) if ($v) $on[] = $nameMap[$k];
    $detail = $label . ' · 需要验证的场景：' . (empty($on) ? '无' : implode('/', $on));
    $db = logit($db, $cfg, $_SESSION['user']['username'], '切换人机验证', $detail);
    saveDb($db, $cfg);
    exit(json_encode(['code' => 1, 'msg' => '已保存：' . $label], JSON_UNESCAPED_UNICODE));
}

// ============ 发送测试邮件（验证 SMTP 配置）============
if ($act === 'test_mail') {
    $to = trim($_POST['email'] ?? '');
    if (!$to || !filter_var($to, FILTER_VALIDATE_EMAIL)) exit(json_encode(['code' => 0, 'msg' => '请填写正确的收件邮箱']));
    $s = array_merge($cfg['smtp'] ?? [], $db['settings']['smtp'] ?? []);
    if (empty($s['host']) || empty($s['user']) || empty($s['pass'])) exit(json_encode(['code' => 0, 'msg' => '请先填写并保存 SMTP 服务器、账号、授权码']));

    $siteName = $db['settings']['site_name'] ?? $cfg['site_name'];
    $fromName = !empty($s['fromname']) ? $s['fromname'] : '思弈云网盘';
    $from = !empty($s['from']) ? $s['from'] : $s['user'];
    $subject = '【' . $siteName . '】邮箱测试';
    $body = '<div style="margin:0;padding:24px 12px;background:#f5f7fb;font-family:-apple-system,\'Segoe UI\',Roboto,sans-serif">'
        . '<div style="max-width:560px;margin:0 auto;background:#fff;border-radius:16px;overflow:hidden;box-shadow:0 6px 24px rgba(30,50,90,.10)">'
        . '<div style="background:linear-gradient(135deg,#1d3a6e 0%,#2b6cff 100%);padding:26px 30px">'
        . '<div style="color:#fff;font-size:18px;font-weight:600">' . htmlspecialchars($siteName) . '</div>'
        . '<div style="margin-top:10px;color:rgba(255,255,255,.85);font-size:13px">邮件通道测试</div></div>'
        . '<div style="padding:30px">'
        . '<div style="font-size:17px;font-weight:600;color:#1f2937;margin-bottom:10px">SMTP 配置正常</div>'
        . '<div style="font-size:14px;line-height:1.8;color:#6b7280">这是一封来自后台的测试邮件。你能收到它，说明验证码邮件也能正常送达。</div>'
        . '<div style="margin-top:22px;padding:14px 16px;background:#eef6ff;border:1px solid #cfe3ff;border-radius:10px;font-size:13px;color:#2159a8">发信账号：' . htmlspecialchars($s['user']) . '<br>发件显示名：' . htmlspecialchars($fromName) . '</div>'
        . '</div><div style="padding:20px 30px;color:#9ca3af;font-size:12px;border-top:1px solid #f0f2f6">© 2026 mtydream网盘 · mtydream cloud 版权所有</div>'
        . '</div></div>';

    $port = intval($s['port'] ?: 465);
    $scheme = ($port == 465) ? 'tls://' : '';
    $fp = @fsockopen($scheme . $s['host'], $port, $errno, $errstr, 15);
    if (!$fp) exit(json_encode(['code' => 0, 'msg' => '连接 SMTP 服务器失败：' . $errstr . ' (' . $errno . ')，请检查服务器地址和端口']));
    stream_set_timeout($fp, 25);
    fgets($fp, 512);
    $cmd = function ($c) use ($fp) {
        fwrite($fp, $c . "\r\n");
        $r = '';
        while ($line = fgets($fp, 512)) { $r .= $line; if (isset($line[3]) && $line[3] === ' ') break; }
        return trim($r);
    };
    $cmd('EHLO ' . $s['host']);
    if ($port == 587 || $port == 25) {
        $cmd('STARTTLS');
        if (!@stream_socket_enable_crypto($fp, true, STREAM_CRYPTO_METHOD_TLS_CLIENT)) { fclose($fp); exit(json_encode(['code' => 0, 'msg' => 'STARTTLS 握手失败'])); }
        $cmd('EHLO ' . $s['host']);
    }
    $cmd('AUTH LOGIN');
    $cmd(base64_encode($s['user']));
    $authResp = $cmd(base64_encode($s['pass']));
    if (strpos($authResp, '235') === false) {
        fclose($fp);
        $hint = strpos($authResp, '535') !== false ? '账号或授权码不正确（请重新生成 16 位授权码；126/163 邮箱还需先解除异地登录拦截）' : $authResp;
        exit(json_encode(['code' => 0, 'msg' => '登录 SMTP 失败：' . $hint]));
    }
    $cmd('MAIL FROM: <' . $from . '>');
    $rcpt = $cmd('RCPT TO: <' . $to . '>');
    if (strpos($rcpt, '250') === false && strpos($rcpt, '251') === false) { fclose($fp); exit(json_encode(['code' => 0, 'msg' => '收件地址被拒绝：' . $rcpt])); }
    $cmd('DATA');
    fwrite($fp, 'From: =?UTF-8?B?' . base64_encode($fromName) . '?= <' . $from . ">\r\n"
        . 'Subject: =?UTF-8?B?' . base64_encode($subject) . "?=\r\n"
        . 'MIME-Version: 1.0' . "\r\n"
        . 'Content-Type: text/html; charset=UTF-8' . "\r\n"
        . 'Content-Transfer-Encoding: base64' . "\r\n\r\n"
        . chunk_split(base64_encode($body), 76, "\r\n") . ".\r\n");
    $end = trim(fgets($fp, 512));
    $cmd('QUIT');
    fclose($fp);
    $db = logit($db, $cfg, $_SESSION['user']['username'], '测试邮件', $to . ' / ' . $end);
    saveDb($db, $cfg);
    if (strpos($end, '250') === false) exit(json_encode(['code' => 0, 'msg' => '邮件投递失败：' . $end]));
    exit(json_encode(['code' => 1, 'msg' => '测试邮件已发送到 ' . $to . '，请查收（含垃圾箱）']));
}

// ============ 用户列表 ============
if ($act === 'userlist') {
    $out = [];
    $onlineWindow = time() - 300; // 5分钟内活跃算在线
    foreach ($db['users'] as $u) {
        $idcard = $u['idcard'] ?? '';
        $mask = $idcard ? (substr($idcard, 0, 4) . '**********' . substr($idcard, -4)) : '';
        $out[] = [
            'id' => $u['id'],
            'username' => $u['username'],
            'email' => $u['email'] ?? null,
            'is_admin' => !empty($u['is_admin']),
            'is_super' => !empty($u['super']) || ($u['username'] ?? '') === 'Mty',
            'admin_perms' => (!empty($u['super']) || ($u['username'] ?? '') === 'Mty')
                ? array_keys($PERM_DEFS)
                : (!array_key_exists('admin_perms', $u)
                    ? array_values(array_diff(array_keys($PERM_DEFS), ['perm']))
                    : (is_array($u['admin_perms'])
                        ? array_values($u['admin_perms'])
                        : (json_decode((string)$u['admin_perms'], true) ?: []))),
            'disabled' => !empty($u['disabled']),
            'vip_expire' => intval($u['vip_expire'] ?? 0),
            'online' => !empty($u['online']) && intval($u['last_active'] ?? 0) > $onlineWindow,
            'realname' => $u['realname'] ?? null,
            'real_verified' => !empty($u['real_verified']),
            'idcard_mask' => $mask,
            'realinfo' => $u['realinfo'] ?? null
        ];
    }
    echo json_encode($out);
    exit;
}

// ============ 停用/恢复账号 ============
if ($act === 'toggle_disable') {
    $uid = $_POST['id'] ?? '';
    $val = intval($_POST['val'] ?? 0);
    $super = isSuper();
    foreach ($db['users'] as &$u) {
        if ((string)$u['id'] !== (string)$uid) continue;
        if (($u['username'] ?? '') === 'Mty' || !empty($u['super'])) exit(json_encode(['code' => 0, 'msg' => '不能操作主管理员']));
        if (!empty($u['is_admin']) && !$super) exit(json_encode(['code' => 0, 'msg' => '仅主管理员可操作副管理员']));
        $u['disabled'] = $val === 1;
    }
    saveDb($db, $cfg);
    echo json_encode(['code' => 1, 'msg' => '操作成功']);
    exit;
}

// ============ 解除用户实名信息 ============
if ($act === 'unbind_realname') {
    $uid = $_POST['id'] ?? '';
    $super = isSuper();
    $targetName = '';
    $found = false;
    foreach ($db['users'] as &$u) {
        if ((string)$u['id'] !== (string)$uid) continue;
        $targetIsSuper = (($u['username'] ?? '') === 'Mty' || !empty($u['super']));
        if ($targetIsSuper && !$super) exit(json_encode(['code' => 0, 'msg' => '仅主管理员可操作']));
        if (!empty($u['is_admin']) && !$super) exit(json_encode(['code' => 0, 'msg' => '仅主管理员可操作副管理员']));
        $targetName = $u['username'];
        $u['realname'] = null;
        $u['idcard'] = null;
        $u['real_verified'] = false;
        $u['real_at'] = 0;
        $u['realinfo'] = null;
        $found = true;
    }
    unset($u);
    if (!$found) exit(json_encode(['code' => 0, 'msg' => '未找到用户']));
    $db = logit($db, $cfg, $_SESSION['user']['username'], '解除实名', $targetName);
    saveDb($db, $cfg);
    echo json_encode(['code' => 1, 'msg' => '已解除该用户实名信息']);
    exit;
}

// ============ 删除用户（含其文件/文件夹） ============
if ($act === 'del_user') {
    $uid = $_POST['id'] ?? '';
    $found = false;
    $super = isSuper();
    foreach ($db['users'] as $k => $u) {
        if ((string)$u['id'] === (string)$uid) {
            if (($u['username'] ?? '') === 'Mty' || !empty($u['super'])) exit(json_encode(['code' => 0, 'msg' => '不能删除主管理员']));
            if (!empty($u['is_admin']) && !$super) exit(json_encode(['code' => 0, 'msg' => '仅主管理员可删除副管理员']));
            unset($db['users'][$k]);
            $found = true;
            break;
        }
    }
    if (!$found) exit(json_encode(['code' => 0, 'msg' => '未找到用户']));
    $db['users'] = array_values($db['users']);
    // 删除该用户全部文件与文件夹
    foreach ($db['files'] as $k => $f) if (($f['uid'] ?? '') == $uid) unset($db['files'][$k]);
    $db['files'] = array_values($db['files']);
    foreach ($db['folders'] as $k => $fd) if (($fd['uid'] ?? '') == $uid) unset($db['folders'][$k]);
    $db['folders'] = array_values($db['folders']);
    $db = logit($db, $cfg, $_SESSION['user']['username'], '删除用户', $uid);
    saveDb($db, $cfg);
    echo json_encode(['code' => 1, 'msg' => '已删除用户及其文件']);
    exit;
}

// ============ 设置/取消管理员 ============
if ($act === 'set_admin') {
    if (!isSuper()) exit(json_encode(['code' => 0, 'msg' => '仅主管理员可增删副管理员']));
    $uid = $_POST['id'] ?? '';
    $val = intval($_POST['val'] ?? 0);
    // 权限：必须由主管理员在勾选后提交，不能空着就设为管理员
    $rawPerms = $_POST['perms'] ?? [];
    if (!is_array($rawPerms)) $rawPerms = [$rawPerms];
    $grant = [];
    foreach ($rawPerms as $k) if (isset($PERM_DEFS[$k]) && $k !== 'perm') $grant[] = $k;
    $grant = array_values(array_unique($grant));
    if ($val === 1 && !$grant) exit(json_encode(['code' => 0, 'msg' => '请先勾选至少一项权限再添加副管理员']));
    foreach ($db['users'] as &$u) {
        if ((string)$u['id'] === (string)$uid) {
            if ((string)$u['id'] === (string)$_SESSION['user']['id']) exit(json_encode(['code' => 0, 'msg' => '不能修改自己的管理员状态']));
            if (($u['username'] ?? '') === 'Mty' || !empty($u['super'])) exit(json_encode(['code' => 0, 'msg' => '不能修改主管理员身份']));
            $u['is_admin'] = $val === 1;
            if ($val === 1) { $u['admin_perms'] = $grant; }
            else { unset($u['super'], $u['admin_perms']); }
            $db = logit($db, $cfg, $_SESSION['user']['username'], $val ? '设为管理员' : '取消管理员', $u['username']);
            saveDb($db, $cfg);
            echo json_encode(['code' => 1, 'msg' => $val ? '已设为管理员' : '已取消管理员']);
            exit;
        }
    }
    exit(json_encode(['code' => 0, 'msg' => '未找到用户']));
}

// ============ 修改副管理员权限（仅主管理员） ============
if ($act === 'set_perms') {
    if (!isSuperRec()) exit(json_encode(['code' => 0, 'msg' => '仅主管理员可分配权限']));
    $uid = $_POST['id'] ?? '';
    $rawPerms = $_POST['perms'] ?? [];
    if (!is_array($rawPerms)) $rawPerms = [$rawPerms];
    $grant = [];
    foreach ($rawPerms as $k) if (isset($PERM_DEFS[$k]) && $k !== 'perm') $grant[] = $k;
    $grant = array_values(array_unique($grant));
    if (!$grant) exit(json_encode(['code' => 0, 'msg' => '请至少保留一项权限']));
    foreach ($db['users'] as &$u) {
        if ((string)$u['id'] === (string)$uid) {
            if (($u['username'] ?? '') === 'Mty' || !empty($u['super'])) exit(json_encode(['code' => 0, 'msg' => '主管理员权限不可修改']));
            if (empty($u['is_admin'])) exit(json_encode(['code' => 0, 'msg' => '该用户不是副管理员']));
            $u['admin_perms'] = $grant;
            $db = logit($db, $cfg, $_SESSION['user']['username'], '修改副管理员权限', $u['username'] . '：' . implode(',', $grant));
            saveDb($db, $cfg);
            echo json_encode(['code' => 1, 'msg' => '权限已更新']);
            exit;
        }
    }
    exit(json_encode(['code' => 0, 'msg' => '未找到用户']));
}

// ============ 广场文件审核列表 ============
if ($act === 'fileaudit') {
    $out = [];
    foreach ($db['files'] as $f) {
        if ($f['perm'] === 'public' || $f['audit'] != 1) {
            $out[] = [
                'id' => $f['id'],
                'name' => $f['name'],
                'uname' => $f['uname'] ?? '未知',
                'audit' => $f['audit'],
                'top' => $f['top'],
                'size' => $f['size'],
                'time' => date('Y-m-d H:i', $f['time'])
            ];
        }
    }
    echo json_encode($out);
    exit;
}

// ============ 通过审核 ============
if ($act === 'pass_audit') {
    $fid = $_POST['id'] ?? '';
    foreach ($db['files'] as &$f) if ($f['id'] == $fid) $f['audit'] = 1;
    $db = logit($db, $cfg, $_SESSION['user']['username'], '审核通过', $fid);
    saveDb($db, $cfg);
    echo json_encode(['code' => 1, 'msg' => '已通过']);
    exit;
}

// ============ 置顶/取消置顶 ============
if ($act === 'toggle_top') {
    $fid = $_POST['id'] ?? '';
    $val = intval($_POST['val'] ?? 0);
    foreach ($db['files'] as &$f) if ($f['id'] == $fid) $f['top'] = $val;
    saveDb($db, $cfg);
    echo json_encode(['code' => 1, 'msg' => '操作成功']);
    exit;
}

// ============ 删除文件（管理员，物理删除） ============
if ($act === 'del_file') {
    $fid = $_POST['id'] ?? '';
    foreach ($db['files'] as $k => $f) {
        if ($f['id'] == $fid) {
            @unlink($cfg['storage_path'] . $f['sname']);
            unset($db['files'][$k]);
            $db['files'] = array_values($db['files']);
            $db = logit($db, $cfg, $_SESSION['user']['username'], '管理员删除文件', $f['name']);
            saveDb($db, $cfg);
            echo json_encode(['code' => 1, 'msg' => '已删除']);
            exit;
        }
    }
    echo json_encode(['code' => 0, 'msg' => '文件不存在']);
    exit;
}

// ============ 清空回收站（单人/全部） ============
if ($act === 'clean_recycle') {
    $uid = $_POST['id'] ?? ''; // 空=全部
    $left = [];
    foreach ($db['recycle'] as $rc) {
        if ($uid !== '' && $rc['uid'] != $uid) { $left[] = $rc; continue; }
        @unlink($cfg['recycle_path'] . $rc['sname']);
    }
    $db['recycle'] = $left;
    $db = logit($db, $cfg, $_SESSION['user']['username'], '清空回收站', $uid === '' ? '全部用户' : '用户:' . $uid);
    saveDb($db, $cfg);
    echo json_encode(['code' => 1, 'msg' => '回收站已清理']);
    exit;
}

// ============ 发送全站通知 ============
if ($act === 'add_notice') {
    $content = trim($_POST['content'] ?? '');
    if ($content === '') exit(json_encode(['code' => 0, 'msg' => '内容不能为空']));
    $db['notices'][] = ['time' => time(), 'content' => $content];
    saveDb($db, $cfg);
    echo json_encode(['code' => 1, 'msg' => '通知已发布']);
    exit;
}
if ($act === 'notice_list') {
    echo json_encode(array_slice(array_reverse($db['notices'] ?? []), 0, 20));
    exit;
}

// ============ 邀请码：生成 / 列表 / 停用 / 删除 ============
if ($act === 'invite_create') {
    $uidIn  = trim($_POST['uid'] ?? '');
    $nameIn = trim($_POST['username'] ?? '');
    $max    = intval($_POST['max'] ?? 0);
    $expireStr = trim($_POST['expire'] ?? '');
    $ti = -1;
    foreach ($db['users'] as $i => $u) {
        if (($uidIn !== '' && (string)$u['id'] === (string)$uidIn) || ($nameIn !== '' && $u['username'] === $nameIn)) { $ti = $i; break; }
    }
    if ($ti < 0) exit(json_encode(['code' => 0, 'msg' => '找不到该用户，请填写正确的用户名或用户ID']));
    $expireTs = $expireStr === '' ? 0 : strtotime($expireStr);
    if (!$expireTs && $expireStr !== '') exit(json_encode(['code' => 0, 'msg' => '过期时间格式错误，例：2026-12-31 23:59']));
    if (!isset($db['invites']) || !is_array($db['invites'])) $db['invites'] = [];
    $chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
    $exist = true; $code = '';
    while ($exist) {
        $code = '';
        for ($i = 0; $i < 10; $i++) $code .= $chars[random_int(0, strlen($chars) - 1)];
        $exist = false;
        foreach ($db['invites'] as $v) { if (($v['code'] ?? '') === $code) { $exist = true; break; } }
    }
    $db['invites'][] = [
        'code'       => $code,
        'uid'        => $db['users'][$ti]['id'],
        'username'   => $db['users'][$ti]['username'],
        'max'        => $max,
        'used'       => 0,
        'expire'     => $expireTs,
        'created_at' => time(),
        'disabled'   => false
    ];
    $db = logit($db, $cfg, $_SESSION['user']['username'], '生成邀请码', $code . ' → ' . $db['users'][$ti]['username']);
    saveDb($db, $cfg);
    exit(json_encode(['code' => 1, 'new_code' => $code, 'msg' => '邀请码已生成']));
}
if ($act === 'invite_list') {
    $out = [];
    $now = time();
    foreach (($db['invites'] ?? []) as $v) {
        $out[] = [
            'code'      => $v['code'],
            'uid'       => $v['uid'] ?? '',
            'username'  => $v['username'] ?? '',
            'max'       => intval($v['max'] ?? 0),
            'used'      => intval($v['used'] ?? 0),
            'expire'    => empty($v['expire']) ? '永久' : date('Y-m-d H:i', intval($v['expire'])),
            'created'   => date('Y-m-d H:i', intval($v['created_at'] ?? 0)),
            'disabled'  => !empty($v['disabled']),
            'is_over'   => (!empty($v['expire']) && $now > intval($v['expire'])) || (intval($v['max'] ?? 0) > 0 && intval($v['used'] ?? 0) >= intval($v['max']))
        ];
    }
    exit(json_encode($out));
}
if ($act === 'invite_toggle') {
    $code = strtoupper(trim($_POST['code'] ?? ''));
    foreach (($db['invites'] ?? []) as $k => $v) {
        if (strtoupper($v['code'] ?? '') === $code) {
            $db['invites'][$k]['disabled'] = empty($v['disabled']);
            saveDb($db, $cfg);
            exit(json_encode(['code' => 1, 'msg' => empty($db['invites'][$k]['disabled']) ? '已启用' : '已停用']));
        }
    }
    exit(json_encode(['code' => 0, 'msg' => '未找到该邀请码']));
}
if ($act === 'invite_del') {
    $code = strtoupper(trim($_POST['code'] ?? ''));
    foreach (($db['invites'] ?? []) as $k => $v) {
        if (strtoupper($v['code'] ?? '') === $code) {
            unset($db['invites'][$k]);
            $db['invites'] = array_values($db['invites']);
            $db = logit($db, $cfg, $_SESSION['user']['username'], '删除邀请码', $code);
            saveDb($db, $cfg);
            exit(json_encode(['code' => 1, 'msg' => '已删除']));
        }
    }
    exit(json_encode(['code' => 0, 'msg' => '未找到该邀请码']));
}

// ============ 兑换码生成 ============
if ($act === 'gen_code') {
    $num = intval($_POST['num'] ?? 1);
    $expireStr = trim($_POST['expire'] ?? '');
    $type = trim($_POST['card_type'] ?? 'month');
    if ($num <= 0) exit(json_encode(['code' => 0, 'msg' => '次数必须大于0']));
    $expireTs = $expireStr === '' ? 0 : strtotime($expireStr);
    if (!$expireTs && $expireStr !== '') exit(json_encode(['code' => 0, 'msg' => '过期时间格式错误']));
    $chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
    $newcode = '';
    for ($i = 0; $i < 10; $i++) $newcode .= $chars[rand(0, strlen($chars) - 1)];
    $db['codes'][] = [
        'code' => $newcode,
        'card_type' => $type,
        'max' => $num,
        'remain' => $num,
        'expire' => $expireTs,
        'created_at' => time()
    ];
    $db = logit($db, $cfg, $_SESSION['user']['username'], '生成兑换码', $newcode . '(' . $type . ')' . ($expireTs ? ' 过期:' . date('Y-m-d H:i', $expireTs) : ' 永久'));
    saveDb($db, $cfg);
    echo json_encode(['code' => 1, 'new_code' => $newcode, 'msg' => '生成成功']);
    exit;
}

// ============ 兑换码列表 ============
if ($act === 'code_list') {
    $out = [];
    $now = time();
    foreach ($db['codes'] as $c) {
        $out[] = [
            'code' => $c['code'],
            'card_type' => $c['card_type'],
            'max' => $c['max'],
            'remain' => $c['remain'],
            'expire' => $c['expire'] == 0 ? '永不过期' : date('Y-m-d H:i', $c['expire']),
            'created_at' => date('Y-m-d H:i', $c['created_at']),
            'is_over' => ($c['expire'] != 0 && $now > $c['expire']) || $c['remain'] <= 0
        ];
    }
    echo json_encode($out);
    exit;
}

// ============ 删除兑换码 ============
if ($act === 'del_code') {
    $code = trim($_POST['code'] ?? '');
    foreach ($db['codes'] as $k => $c) {
        if ($c['code'] === $code) { unset($db['codes'][$k]); $db['codes'] = array_values($db['codes']); saveDb($db, $cfg); echo json_encode(['code' => 1, 'msg' => '已删除']); exit; }
    }
    echo json_encode(['code' => 0, 'msg' => '未找到']);
    exit;
}

// ============ 全部用户文件夹 ============
if ($act === 'all_folder') {
    $out = [];
    foreach ($db['folders'] as $fd) {
        $uname = '未知';
        foreach ($db['users'] as $u) if ($u['id'] == $fd['uid']) { $uname = $u['username']; break; }
        $out[] = ['id' => $fd['id'], 'name' => $fd['name'], 'owner' => $uname];
    }
    echo json_encode($out);
    exit;
}
if ($act === 'admin_folder_del') {
    $fid = trim($_POST['id'] ?? '');
    foreach ($db['folders'] as $k => $fd) {
        if ($fd['id'] == $fid) {
            foreach ($db['files'] as $f) if (($f['folder_id'] ?? '') === $fid) exit(json_encode(['code' => 0, 'msg' => '文件夹内有文件']));
            unset($db['folders'][$k]); $db['folders'] = array_values($db['folders']); saveDb($db, $cfg);
            echo json_encode(['code' => 1, 'msg' => '已删除']); exit;
        }
    }
    echo json_encode(['code' => 0, 'msg' => '未找到']);
    exit;
}

// ============ 网站管理：全部列表 ============
if ($act === 'site_admin_list') {
    $out = [];
    foreach (($db['sites'] ?? []) as $s) {
        $out[] = [
            'id'    => $s['id'],
            'name'  => $s['name'],
            'url'   => $s['url'],
            'uname' => $s['uname'] ?? '未知',
            'top'   => $s['top'] ?? 0,
            'audit' => $s['audit'],
            'time'  => date('Y-m-d H:i', $s['time'])
        ];
    }
    usort($out, function ($a, $b) {
        if ($a['top'] != $b['top']) return $b['top'] - $a['top'];
        return strcmp($b['time'], $a['time']);
    });
    echo json_encode($out);
    exit;
}

// ============ 网站审核通过 ============
if ($act === 'site_pass_audit') {
    $sid = $_POST['id'] ?? '';
    if (isset($db['sites']) && is_array($db['sites'])) {
        foreach ($db['sites'] as $k => $s) {
            if ($s['id'] == $sid) { $db['sites'][$k]['audit'] = 1; break; }
        }
    }
    $db = logit($db, $cfg, $_SESSION['user']['username'], '网站审核通过', $sid);
    saveDb($db, $cfg);
    echo json_encode(['code' => 1, 'msg' => '已通过']);
    exit;
}

// ============ 网站置顶/取消置顶 ============
if ($act === 'site_toggle_top') {
    $sid = $_POST['id'] ?? '';
    $val = intval($_POST['val'] ?? 0);
    if (isset($db['sites']) && is_array($db['sites'])) {
        foreach ($db['sites'] as $k => $s) {
            if ($s['id'] == $sid) { $db['sites'][$k]['top'] = $val; break; }
        }
    }
    saveDb($db, $cfg);
    echo json_encode(['code' => 1, 'msg' => '操作成功']);
    exit;
}

// ============ 网站删除 ============
if ($act === 'site_admin_del') {
    $sid = $_POST['id'] ?? '';
    foreach (($db['sites'] ?? []) as $k => $s) {
        if ($s['id'] == $sid) {
            unset($db['sites'][$k]);
            $db['sites'] = array_values($db['sites']);
            $db = logit($db, $cfg, $_SESSION['user']['username'], '管理员删除网站', $s['name']);
            saveDb($db, $cfg);
            echo json_encode(['code' => 1, 'msg' => '已删除']);
            exit;
        }
    }
    echo json_encode(['code' => 0, 'msg' => '未找到']);
    exit;
}

// ============ 操作日志 ============
if ($act === 'log_list') {
    $logs = array_reverse($db['logs'] ?? []);
    echo json_encode(array_slice($logs, 0, 100));
    exit;
}
if ($act === 'log_clear') {
    $db['logs'] = [];
    saveDb($db, $cfg);
    echo json_encode(['code' => 1, 'msg' => '日志已清空']);
    exit;
}

echo json_encode(['code' => 0, 'msg' => '未知操作']);
