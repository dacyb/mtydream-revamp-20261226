<?php
// ==========================================
// 人机验证模式的公开配置（前端适配层读取）
// 只暴露模式与公开 sitekey，不含任何密钥
// ==========================================
header('Content-Type:application/json;charset=utf-8');
header('Cache-Control:no-store, no-cache, must-revalidate');
$cfg = require __DIR__ . '/config.php';
$mode = (string)($cfg['captcha_mode'] ?? 'cf');
$dbFile = $cfg['db_file'] ?? '';
if ($dbFile && is_file($dbFile)) {
    $db = json_decode((string)@file_get_contents($dbFile), true);
    if (is_array($db) && isset($db['settings']['captcha_mode'])) {
        $mode = (string)$db['settings']['captcha_mode'];
    }
}
if (!in_array($mode, ['cf', 'siyi', 'off'], true)) $mode = 'cf';
if ($mode === 'cf' && empty($cfg['cf_secret'])) $mode = 'siyi';

// 各场景是否需要验证（未配置时默认全要）
$defs = ['login' => 1, 'register' => 1, 'forgot' => 1, 'account' => 1, 'send_code' => 1, 'support' => 1];
$sc = (isset($db) && is_array($db) && isset($db['settings']['captcha_scene']) && is_array($db['settings']['captcha_scene']))
    ? $db['settings']['captcha_scene'] : null;
$scenes = [];
foreach ($defs as $k => $v) $scenes[$k] = $sc === null ? 1 : (int)!empty($sc[$k]);

exit(json_encode([
    'mode'    => $mode,
    'sitekey' => $mode === 'cf' ? (string)($cfg['cf_sitekey'] ?? '') : '',
    'scenes'  => $scenes,
], JSON_UNESCAPED_UNICODE));
