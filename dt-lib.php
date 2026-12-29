<?php
/* =========================================================
 * 钉钉群机器人 · 公共库（dt-lib.php）
 * 站点：mtydream 共享云盘
 * 用法：被 dingtalk.php 与站内 API（api_file.php / api_auth.php）引用
 * 配置文件：同目录 .dt_9c3f1a7e.db（隐藏名，防公开下载；首次访问自动生成）
 * 日志文件：同目录 .dt_5b8e2d41.db（最多保留 200 条）
 * ========================================================= */

if (!defined('DT_LIB')) define('DT_LIB', 1);

/* 无 mbstring 时的安全替代 */
function dt_cut($s, $n) {
    return function_exists('mb_substr') ? mb_substr((string)$s, 0, $n, 'UTF-8') : substr((string)$s, 0, $n);
}
function dt_has($hay, $needle) {
    if ($needle === '') return true;
    return function_exists('mb_strpos') ? (mb_strpos($hay, $needle, 0, 'UTF-8') !== false) : (strpos($hay, $needle) !== false);
}


function dt_cfg_path() { return __DIR__ . '/.dt_9c3f1a7e.php'; }   // .php 后缀：即使被直接访问也只执行 exit，不吐内容
function dt_log_path() { return __DIR__ . '/.dt_5b8e2d41.php'; }

/* 读取配置（带默认值与自动落盘） */
function dt_read_json($f) {
    if (!is_file($f)) return null;
    $raw = (string)@file_get_contents($f);
    $p = strpos($raw, '?>');
    if ($p !== false) $raw = substr($raw, $p + 2);   // 剥掉文件头的退出标记
    $j = json_decode(trim($raw), true);
    return is_array($j) ? $j : null;
}
function dt_write_json($f, $data, $pretty = false) {
    $flag = JSON_UNESCAPED_UNICODE | ($pretty ? JSON_PRETTY_PRINT : 0);
    return @file_put_contents($f, "<?php exit; ?>\n" . json_encode($data, $flag), LOCK_EX);
}

function dt_config($reload = false) {
    static $cfg = null;
    if ($cfg !== null && !$reload) return $cfg;
    $def = [
        'token'   => '',                 // 钉钉机器人 access_token
        'secret'  => '',                 // 加签密钥（安全设置选「加签」时填）
        'keyword' => 'mtydream',         // 安全设置选「自定义关键词」时填
        'enabled' => true,               // 总开关
        'apikey'  => md5(uniqid('mtdt', true) . mt_rand()),
        'events'  => ['upload' => false, 'register' => false, 'login' => false, 'log' => false],
        'updated' => 0,
    ];
    $f = dt_cfg_path();
    if (is_file($f)) {
        $j = dt_read_json($f);
        if (is_array($j)) $def = array_merge($def, $j);
    } else {
        dt_write_json($f, $def, true);
    }
    return $cfg = $def;
}

function dt_save_config(array $cfg) {
    $cfg['updated'] = time();
    dt_write_json(dt_cfg_path(), $cfg, true);
    dt_config(true);
    return true;
}

/* 写日志（最多 200 条，最新的在前） */
function dt_log($type, $text, $ok, $detail = '') {
    $f = dt_log_path();
    $list = [];
    if (is_file($f)) {
        $j = dt_read_json($f);
        if (is_array($j)) $list = $j;
    }
    array_unshift($list, [
        'time'   => date('Y-m-d H:i:s'),
        'type'   => $type,
        'text'   => dt_cut($text, 120),
        'ok'     => (bool)$ok,
        'detail' => dt_cut($detail, 200),
    ]);
    if (count($list) > 200) $list = array_slice($list, 0, 200);
    dt_write_json($f, $list);
}

/* 组装文本消息（自动补安全关键词） */
function dt_payload_text(array $cfg, $text, $atAll = false, $atMobiles = []) {
    $kw = trim((string)($cfg['keyword'] ?? ''));
    if ($kw !== '' && !dt_has($text, $kw)) {
        $text = '[' . $kw . '] ' . $text;
    }
    $at = ['isAtAll' => (bool)$atAll];
    $mobiles = array_values(array_filter(array_map('trim', (array)$atMobiles)));
    if ($mobiles) $at['atMobiles'] = $mobiles;
    return ['msgtype' => 'text', 'text' => ['content' => $text], 'at' => $at];
}

/* 组装 Markdown 消息 */
function dt_payload_md(array $cfg, $title, $text, $atAll = false) {
    $kw = trim((string)($cfg['keyword'] ?? ''));
    if ($kw !== '' && !dt_has($text . $title, $kw)) {
        $title = '[' . $kw . '] ' . $title;
    }
    return [
        'msgtype'  => 'markdown',
        'markdown' => ['title' => $title, 'text' => $text],
        'at'       => ['isAtAll' => (bool)$atAll],
    ];
}

/* 真正发送（返回 ['ok'=>bool,'errcode'=>int,'errmsg'=>string]） */
function dt_send(array $cfg, array $payload, $timeout = 8) {
    $out = ['ok' => false, 'errcode' => -1, 'errmsg' => ''];
    if (empty($cfg['token'])) {
        $out['errmsg'] = '未配置 access_token';
        return $out;
    }
    $url = 'https://oapi.dingtalk.com/robot/send?access_token=' . urlencode($cfg['token']);
    if (!empty($cfg['secret'])) {
        $ts   = (string)round(microtime(true) * 1000);
        $sign = base64_encode(hash_hmac('sha256', $ts . "\n" . $cfg['secret'], $cfg['secret'], true));
        $url .= '&timestamp=' . $ts . '&sign=' . urlencode($sign);
    }
    $body = json_encode($payload, JSON_UNESCAPED_UNICODE);
    $resp = '';

    if (function_exists('curl_init')) {
        /* 主机出网 DNS 偶尔超时，失败后自动重试，避免日志漏推 */
        for ($try = 0; $try < 3; $try++) {
            $ch = curl_init($url);
            curl_setopt_array($ch, [
                CURLOPT_POST           => true,
                CURLOPT_POSTFIELDS     => $body,
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_HTTPHEADER     => ['Content-Type: application/json;charset=utf-8'],
                CURLOPT_TIMEOUT        => $timeout,
                CURLOPT_CONNECTTIMEOUT => 4,
                CURLOPT_SSL_VERIFYPEER => false,
                CURLOPT_SSL_VERIFYHOST => false,
            ]);
            $resp = curl_exec($ch);
            if ($resp !== false) { curl_close($ch); break; }
            $out['errmsg'] = '网络错误：' . curl_error($ch);
            curl_close($ch);
            if ($try < 2) usleep(300000);
        }
    } else {
        $ctx = stream_context_create(['http' => [
            'method'  => 'POST',
            'header'  => "Content-Type: application/json;charset=utf-8\r\n",
            'content' => $body,
            'timeout' => $timeout,
        ], 'ssl' => ['verify_peer' => false, 'verify_peer_name' => false]]);
        $resp = @file_get_contents($url, false, $ctx);
    }

    $r = json_decode((string)$resp, true);
    if (is_array($r)) {
        $out['errcode'] = isset($r['errcode']) ? (int)$r['errcode'] : -1;
        $out['errmsg']  = (string)($r['errmsg'] ?? '');
        $out['ok']      = ($out['errcode'] === 0);
    } elseif ($out['errmsg'] === '') {
        $out['errmsg'] = '未收到钉钉响应' . ($resp === '' ? '（可能被主机禁止外连）' : '：' . dt_cut($resp, 120));
    }
    return $out;
}

/* 站内事件通知（供 API 调用；开关关闭或无 token 时直接返回，不发请求） */
function dt_notify($event, $text) {
    $cfg = dt_config();
    if (empty($cfg['enabled']) || empty($cfg['token'])) return false;
    if (empty($cfg['events'][$event])) return false;
    $r = dt_send($cfg, dt_payload_text($cfg, $text), 3);
    dt_log('event:' . $event, $text, !empty($r['ok']), $r['errmsg']);
    return !empty($r['ok']);
}

/* 站点操作日志同步到钉钉（api_auth / api_admin 的日志写入点调用） */
function dt_log_push(array $row) {
    $cfg = dt_config();
    if (empty($cfg['enabled']) || empty($cfg['token'])) return false;
    if (empty($cfg['events']['log'])) return false;
    $action = trim((string)($row['action'] ?? ''));
    if ($action === '') return false;
    if (!dt_rate_limit('logpush', 12)) return false;   // 每分钟最多 12 条，防刷屏
    $u = trim((string)($row['username'] ?? ''));
    $d = trim((string)($row['detail'] ?? ''));
    $text = '站点日志 · ' . $action . "\n"
          . '用户：' . ($u === '' ? '未知' : $u) . "\n"
          . ($d !== '' ? '详情：' . dt_cut($d, 160) . "\n" : '')
          . '时间：' . date('m-d H:i:s', (int)($row['time'] ?? time()));
    $r = dt_send($cfg, dt_payload_text($cfg, $text), 2);
    dt_log('log:' . $action, $text, !empty($r['ok']), $r['errmsg']);
    return !empty($r['ok']);
}

/* 简易频率限制：$who 每 60 秒最多 $max 条 */
function dt_rate_limit($who, $max = 20) {
    $f = __DIR__ . '/.dt_2a7f6c93.db';
    $now = time();
    $all = dt_read_json($f) ?: [];
    $k = md5((string)$who);
    $arr = array_values(array_filter($all[$k] ?? [], function ($t) use ($now) { return $now - (int)$t < 60; }));
    if (count($arr) >= $max) return false;
    $arr[] = $now;
    $all[$k] = $arr;
    if (count($all) > 200) $all = array_slice($all, -200, 200, true);
    dt_write_json($f, $all);
    return true;
}
