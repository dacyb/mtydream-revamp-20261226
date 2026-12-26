<?php
/* 钉钉群机器人 · 控制台 + HTTP 接口  |  需管理员登录后打开 */
ini_set('session.gc_maxlifetime', 2592000);
@session_start();
header('X-Robots-Tag: noindex, nofollow');
require_once __DIR__ . '/dt-lib.php';

$act     = $_GET['act'] ?? $_POST['act'] ?? '';
$cfg     = dt_config();
$isAdmin = !empty($_SESSION['user']['is_admin']);
$key     = (string)($_REQUEST['key'] ?? ($_SERVER['HTTP_X_DT_KEY'] ?? ''));
$keyOk   = ($key !== '' && !empty($cfg['apikey']) && hash_equals((string)$cfg['apikey'], $key));

function jout($d, $h = 200) {
    http_response_code($h);
    header('Content-Type: application/json;charset=utf-8');
    echo json_encode($d, JSON_UNESCAPED_UNICODE);
    exit;
}
function dbody() {
    $j = json_decode((string)file_get_contents('php://input'), true);
    return is_array($j) ? $j : [];
}

if ($act === 'status') {
    if (!$isAdmin && !$keyOk) jout(['ok' => false, 'msg' => '无权访问'], 403);
    jout(['ok' => true, 'data' => ['configured' => !empty($cfg['token']), 'enabled' => !empty($cfg['enabled']),
        'has_secret' => !empty($cfg['secret']), 'keyword' => $cfg['keyword'], 'events' => $cfg['events'], 'apikey' => $cfg['apikey']]]);
}
if ($act === 'config') {
    if (!$isAdmin) jout(['ok' => false, 'msg' => '请先用管理员账号登录'], 403);
    $in = dbody();
    if (isset($in['token']))   $cfg['token']   = trim((string)$in['token']);
    if (isset($in['secret']))  $cfg['secret']  = trim((string)$in['secret']);
    if (isset($in['keyword'])) $cfg['keyword'] = trim((string)$in['keyword']);
    $cfg['enabled'] = !empty($in['enabled']);
    if (isset($in['events']) && is_array($in['events'])) {
        foreach (['upload', 'register', 'login', 'log'] as $ev) $cfg['events'][$ev] = !empty($in['events'][$ev]);
    }
    if (preg_match('/access_token=([A-Za-z0-9]+)/', $cfg['token'], $m)) $cfg['token'] = $m[1];
    dt_save_config($cfg);
    jout(['ok' => true, 'msg' => '已保存']);
}
if ($act === 'reset_key') {
    if (!$isAdmin) jout(['ok' => false, 'msg' => '请先用管理员账号登录'], 403);
    $cfg['apikey'] = md5(uniqid('mtdt', true) . mt_rand());
    dt_save_config($cfg);
    jout(['ok' => true, 'apikey' => $cfg['apikey']]);
}
if ($act === 'send' || $act === 'test') {
    if (!$isAdmin && !$keyOk) jout(['ok' => false, 'msg' => '无权调用：需要管理员登录或正确的 key'], 403);
    if (!dt_rate_limit($isAdmin ? 'admin' : 'key', 30)) jout(['ok' => false, 'msg' => '发送过于频繁'], 429);
    $in    = array_merge($_GET, dbody(), $_POST);
    $type  = (($in['type'] ?? 'text') === 'md') ? 'md' : 'text';
    $atAll = !empty($in['atall']);
    $title = trim((string)($in['title'] ?? 'mtydream 通知'));
    $text  = trim((string)($in['text'] ?? ''));
    if ($act === 'test' && $text === '') $text = '这是一条来自 mtydream 共享云盘的测试消息';
    if ($text === '') jout(['ok' => false, 'msg' => '内容不能为空']);
    $pl = $type === 'md' ? dt_payload_md($cfg, $title, $text, $atAll) : dt_payload_text($cfg, $text, $atAll);
    $r  = dt_send($cfg, $pl);
    dt_log($act, $text, $r['ok'], $r['errcode'] . ' ' . $r['errmsg']);
    jout(['ok' => $r['ok'], 'errcode' => $r['errcode'], 'errmsg' => $r['errmsg'],
          'msg' => $r['ok'] ? '发送成功' : ('发送失败：' . $r['errmsg'])]);
}
if ($act === 'log') {
    if (!$isAdmin) jout(['ok' => false, 'msg' => '请先用管理员账号登录'], 403);
    $f = dt_log_path();
    $l = dt_read_json($f) ?: [];
    jout(['ok' => true, 'list' => array_slice($l, 0, 50)]);
}
if ($act === 'event') {
    if (!$keyOk) jout(['ok' => false, 'msg' => 'key 无效'], 403);
    $in = array_merge($_GET, dbody());
    $tx = (string)($in['text'] ?? '');
    if ($tx === '') jout(['ok' => false, 'msg' => 'text 不能为空']);
    jout(['ok' => dt_notify((string)($in['e'] ?? 'upload'), $tx), 'msg' => 'ok']);
}
if ($act !== '') jout(['ok' => false, 'msg' => '未知操作'], 404);

$tokens  = htmlspecialchars((string)$cfg['token'], ENT_QUOTES);
$secrets = htmlspecialchars((string)$cfg['secret'], ENT_QUOTES);
$kws     = htmlspecialchars((string)$cfg['keyword'], ENT_QUOTES);
$apik    = htmlspecialchars((string)$cfg['apikey'], ENT_QUOTES);
$base    = htmlspecialchars('https://' . ($_SERVER['HTTP_HOST'] ?? 'mtydream.wwh.us.ci') . '/dingtalk.php', ENT_QUOTES);
$eV = !empty($cfg['events']['upload']) ? 'checked' : '';
$eR = !empty($cfg['events']['register']) ? 'checked' : '';
$eL = !empty($cfg['events']['login']) ? 'checked' : '';
$eG = !empty($cfg['events']['log']) ? 'checked' : '';
$en = !empty($cfg['enabled']) ? 'checked' : '';
$badge = !empty($cfg['token']) ? '<span class="b ok">已接入</span>' : '<span class="b warn">未配置 Token</span>';
header('Content-Type: text/html;charset=utf-8');
?>
<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>钉钉机器人 · 控制台</title><style>
:root{--p:#2563eb;--i:#0f1115;--i2:#52525b;--i3:#8f8f97;--bg:#fafafa;--l:#e7e7ea}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--i);font:14px/1.6 -apple-system,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif}
a{color:var(--p);text-decoration:none}.w{max-width:1040px;margin:0 auto;padding:24px 18px 56px}
header{display:flex;align-items:center;gap:9px;flex-wrap:wrap;margin-bottom:16px}
h1{font-size:19px;margin:0;font-weight:700}
.b{font-size:12px;padding:3px 9px;border-radius:99px;border:1px solid var(--l);background:#fff;color:var(--i2)}
.b.ok{border-color:#bfe0cd;background:#f2fbf6;color:#15803d}.b.warn{border-color:#f0d9b8;background:#fffaf0;color:#b45309}
.c{background:#fff;border:1px solid var(--l);border-radius:14px;padding:17px 19px;margin-bottom:13px}
.c h2{font-size:15px;margin:0 0 3px;font-weight:600;display:flex;gap:8px;align-items:center}
.c h2::before{content:"";width:3px;height:14px;background:var(--i);border-radius:2px}
.s{color:var(--i3);font-size:12.5px;margin:0 0 13px}
label{display:block;font-size:13px;color:var(--i2);margin:0 0 6px}
input[type=text],input[type=password],textarea{width:100%;padding:9px 11px;border:1px solid var(--l);border-radius:8px;font:13.5px/1.5 inherit;background:#fff;color:var(--i);outline:none}
input:focus,textarea:focus{border-color:var(--p);box-shadow:0 0 0 3px rgba(37,99,235,.12)}
textarea{min-height:96px;resize:vertical}
.r{display:flex;gap:11px;flex-wrap:wrap}.r>div{flex:1 1 250px;min-width:0}.m{margin-top:12px}
.btn{display:inline-flex;gap:6px;align-items:center;padding:9px 16px;border-radius:8px;border:1px solid var(--i);background:var(--i);color:#fff;font-size:13.5px;cursor:pointer}
.btn:hover{opacity:.88}.btn.g{background:#fff;color:var(--i);border-color:var(--l)}.btn.g:hover{border-color:var(--i3);opacity:1}
.btn.s{padding:6px 12px;font-size:12.5px}
.sw{display:flex;gap:9px;align-items:center;padding:10px 12px;border:1px solid var(--l);border-radius:9px;background:#fff;font-size:13px;color:var(--i2)}
.sw input{width:16px;height:16px;accent-color:var(--i)}
.tabs{display:flex;gap:8px;margin-bottom:11px}
.t{padding:7px 14px;border-radius:8px;border:1px solid var(--l);background:#fff;color:var(--i2);font-size:13px;cursor:pointer}
.t.on{background:var(--i);color:#fff;border-color:var(--i)}
pre{background:#0f1115;color:#e6e6e6;border-radius:9px;padding:13px 15px;font:12.5px/1.7 ui-monospace,Consolas,monospace;overflow:auto;white-space:pre-wrap;word-break:break-all;margin:0}
pre em{color:#7cc4ff;font-style:normal}
.h{font-size:12.5px;color:var(--i3);margin-top:8px}
.kv{display:flex;gap:8px;align-items:center}.kv input{flex:1 1 auto;font:12.5px/1.5 ui-monospace,Consolas,monospace;color:var(--i2)}
table{width:100%;border-collapse:collapse;font-size:13px}th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--l);vertical-align:top}
th{color:var(--i3);font-weight:500;font-size:12.5px}td.ok{color:#15803d}td.no{color:#b91c1c}
#toast{position:fixed;left:50%;top:18px;transform:translate(-50%,-14px);background:var(--i);color:#fff;padding:9px 18px;border-radius:9px;font-size:13.5px;opacity:0;pointer-events:none;transition:.25s;z-index:9}
#toast.on{opacity:1;transform:translate(-50%,0)}
.gate{max-width:430px;margin:12vh auto;text-align:center;background:#fff;border:1px solid var(--l);border-radius:14px;padding:30px 24px}
</style></head><body>
<?php if (!$isAdmin): ?>
<div class="gate"><h1>钉钉机器人控制台</h1><p class="s">只对站点管理员开放。请先用管理员账号登录网盘，再刷新本页。</p><a class="btn" href="/login.html">去登录</a></div>
<?php else: ?>
<div class="w">
<header><h1>钉钉群机器人</h1><?php echo $badge; ?>
<span class="b"><?php echo !empty($cfg['enabled']) ? '总开关：开' : '总开关：关'; ?></span>
<span class="b">加签：<?php echo !empty($cfg['secret']) ? '已启用' : '未启用'; ?></span>
<span style="flex:1"></span>
<a class="btn g s" href="https://open.dingtalk.com/document/orgapp/custom-robot-access" target="_blank" rel="noopener">钉钉文档</a></header>

<div class="c"><h2>接入配置</h2><p class="s">钉钉群 → 群设置 → 智能群助手 → 添加机器人 → 自定义。安全设置三选一：加签（推荐）/ 自定义关键词 / IP 白名单。</p>
<div class="r">
<div><label>Access Token 或完整 Webhook 地址</label><input type="text" id="token" placeholder="整串地址粘进来也行，会自动提取 token" value="<?php echo $tokens; ?>"></div>
<div><label>加签密钥 Secret（SEC 开头）</label><input type="password" id="secret" placeholder="SECxxxxxxxx" value="<?php echo $secrets; ?>"></div></div>
<div class="r m">
<div><label>安全关键词（关键词模式用，缺了会自动补到开头）</label><input type="text" id="keyword" value="<?php echo $kws; ?>"></div>
<div><label>总开关</label><div class="sw"><input type="checkbox" id="enabled" <?php echo $en; ?>> 允许站内事件自动推送</div></div></div>
<div class="m"><button class="btn" onclick="saveCfg()">保存配置</button>
<button class="btn g" onclick="api('test',{}).then(function(d){toast(d.msg)})">发测试消息</button>
<button class="btn g" onclick="loadLog()">刷新日志</button></div></div>

<div class="c"><h2>发消息</h2><p class="s">电脑上直接推到群，支持纯文本与 Markdown 卡片。</p>
<div class="tabs"><div class="t on" id="tT" onclick="setType('text')">纯文本</div><div class="t" id="tM" onclick="setType('md')">Markdown 卡片</div></div>
<div id="mdBox" style="display:none;margin-bottom:11px"><label>卡片标题</label><input type="text" id="mdTitle" value="mtydream 通知"></div>
<label>内容</label><textarea id="msg" placeholder="今天网盘已备份完成，共 5 个文件。"></textarea>
<div class="m" style="display:flex;gap:10px;align-items:center;flex-wrap:wrap">
<div class="sw" style="flex:0 0 auto"><input type="checkbox" id="atAll"> @所有人</div>
<button class="btn" onclick="sendMsg()">发送到钉钉群</button><span class="h" style="margin:0" id="rs"></span></div></div>

<div class="c"><h2>站内事件自动通知</h2><p class="s">开启后有人上传 / 注册 / 登录时自动推一条。家庭自用建议只开「上传」。</p>
<div class="r"><div class="sw"><input type="checkbox" id="eU" <?php echo $eV; ?>> 有人上传文件</div>
<div class="sw"><input type="checkbox" id="eR" <?php echo $eR; ?>> 有新用户注册</div>
<div class="sw"><input type="checkbox" id="eL" <?php echo $eL; ?>> 有人登录</div>
<div class="sw"><input type="checkbox" id="eG" <?php echo $eG; ?>> 站点日志（后台改动 · 上下线 · 改密等）</div></div>
<div class="m"><button class="btn g" onclick="saveCfg()">保存开关</button></div></div>

<div class="c"><h2>接口调用</h2><p class="s">家里任何设备都能调，带上 key 即可；key 泄露就在这里重置。</p>
<div class="kv"><input type="text" id="apikey" readonly value="<?php echo $apik; ?>">
<button class="btn g s" onclick="copyKey()">复制</button>
<button class="btn g s" onclick="resetKey()">重置</button></div>
<p class="h" style="margin-bottom:10px">基础地址：<?php echo $base; ?></p>
<pre><em># 文本消息（GET 或 POST 都行）</em>
curl "<?php echo $base; ?>?act=send&key=<?php echo $apik; ?>&text=家里网盘有3个新文件"

<em># Markdown 卡片</em>
curl -X POST "<?php echo $base; ?>?act=send&key=<?php echo $apik; ?>" -H "Content-Type: application/json" -d '{"type":"md","title":"备份完成","text":"### 备份完成\n- 文件：5 个"}'</pre></div>

<div class="c"><h2>最近发送记录</h2><p class="s">显示最近 50 条，最多留 200 条。</p>
<table id="lt"><thead><tr><th style="width:148px">时间</th><th style="width:88px">类型</th><th>内容</th><th style="width:62px">结果</th></tr></thead>
<tbody><tr><td colspan="4" style="color:#8f8f97">点「刷新日志」加载</td></tr></tbody></table></div>
</div><div id="toast"></div>
<script>
var TP='text';
function toast(t){var e=document.getElementById('toast');e.textContent=t;e.classList.add('on');clearTimeout(window._x);window._x=setTimeout(function(){e.classList.remove('on')},2200)}
function setType(t){TP=t;document.getElementById('tT').classList.toggle('on',t==='text');document.getElementById('tM').classList.toggle('on',t==='md');document.getElementById('mdBox').style.display=t==='md'?'block':'none'}
function copyKey(){var i=document.getElementById('apikey');if(navigator.clipboard){navigator.clipboard.writeText(i.value)}i.select();toast('已复制')}
function api(a,b){return fetch('dingtalk.php?act='+a,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b||{}),cache:'no-store'}).then(function(r){return r.json()})}
function saveCfg(){api('config',{token:document.getElementById('token').value.trim(),secret:document.getElementById('secret').value.trim(),keyword:document.getElementById('keyword').value.trim(),enabled:document.getElementById('enabled').checked,events:{upload:document.getElementById('eU').checked,register:document.getElementById('eR').checked,login:document.getElementById('eL').checked,log:document.getElementById('eG').checked}}).then(function(d){toast(d.msg||'已保存')}).catch(function(){toast('保存失败')})}
function sendMsg(){var t=document.getElementById('msg').value.trim();if(!t){toast('内容不能为空');return}
api('send',{type:TP,title:document.getElementById('mdTitle').value.trim(),text:t,atall:document.getElementById('atAll').checked}).then(function(d){document.getElementById('rs').textContent=d.msg;toast(d.msg);if(d.ok)loadLog()})}
function resetKey(){if(!confirm('重置后旧 key 立即失效，确定？'))return;api('reset_key',{}).then(function(d){if(d.apikey){document.getElementById('apikey').value=d.apikey;toast('已重置')}})}
function loadLog(){api('log',{}).then(function(d){var tb=document.querySelector('#lt tbody');
if(!d.list||!d.list.length){tb.innerHTML='<tr><td colspan="4" style="color:#8f8f97">还没有记录</td></tr>';return}
tb.innerHTML=d.list.map(function(x){return '<tr><td>'+x.time+'</td><td>'+x.type+'</td><td>'+String(x.text||'').replace(/[<>&]/g,function(c){return{'<':'&lt;','>':'&gt;','&':'&amp;'}[c]})+'</td><td class="'+(x.ok?'ok':'no')+'">'+(x.ok?'成功':'失败')+'</td></tr>'}).join('')})}
</script>
<?php endif; ?>
</body></html>
