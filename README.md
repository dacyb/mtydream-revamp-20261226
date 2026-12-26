# mtydream-revamp-20261226（公开）

mtydream 共享云盘 2026-12-24 ~ 12-26 的改动快照，**不含任何密钥**。
含凭据的配套文件在私密仓：`mtydream-revamp-secrets-20261226`。

## 本次改了什么

### 1. 人机验证：三模式 + 场景级开关
- `captcha_mode.php`：公开只读接口，输出 `{mode, sitekey, scenes}`，`no-store`；`mode=cf` 但缺 `cf_secret` 时自动降级 `siyi`
- `api_auth.php`：新增 `capMode()` / `capSceneNeed()`，`capOk($tok,$cfg,$mode,$db,$scene)` 支持按场景跳过
- 后台可分别开关：登录、注册、找回账号、改密/注销/绑定邮箱、其他发码、客服留言

### 2. 后台界面精修（蓝白黑，拒绝五彩）
- 主按钮纯黑 `#101828`，次要按钮白底细边；删除/成功类改为淡底深字描边
- 卡片 14px 圆角 + 极淡阴影，标题下细分隔线；统计数字改深墨色
- 表格去掉竖线，仅行分隔；状态标签全部降饱和

### 3. 站点日志同步到钉钉
- `dt-lib.php`：新增 `dt_log_push($row)`，按分钟限流 12 条
- `api_admin.php`：`logit()` 统一出口写入后即推送
- `api_auth.php`：注册、上线、下线、找回、绑定邮箱、实名、改密、注销、兑换 VIP 等 10 个写入点
- `dingtalk.php`：控制台新增「站点日志」开关，支持 key 鉴权接口调用

## 文件清单

| 文件 | 说明 |
|---|---|
| `admin.html` | 后台页面（含人机验证卡片、场景开关、UI 精修） |
| `api_admin.php` | 后台接口（含日志同步、容错统计） |
| `api_auth.php` | 认证接口（含场景级验证码、日志推送） |
| `captcha_mode.php` | 验证模式公开接口 |
| `dt-lib.php` | 钉钉通知库（含 `dt_log_push`） |
| `dingtalk.php` | 钉钉控制台与 HTTP 接口 |
| `home.html` `login.html` `register.html` `forgot.html` `support.html` | 引用版本号更新 |

## 部署

1. 本仓文件覆盖到站点根目录。
2. 另需从私密仓取 `config.php`、`captcha.js`、`.dt_9c3f1a7e.php`、`.htaccess`。
3. 数据库 `.mt_9f3a7c.db` 不入库，需从主机备份恢复。
4. 若改过 `captcha.js` 内容，记得把引用页面的 `?v=` 版本号一起改（主机给 js 设了 12 小时强缓存）。

## 说明

本仓仅含本次改动涉及的文件，不是完整站点。历史完整快照在 `mtydream-netdisk`(私密) / `mtydream-netdisk-web`(公开)。
