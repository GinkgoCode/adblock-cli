# adblock-cli

轻量、零依赖、安全可逆的 `hosts` 广告域名拦截命令行工具，遵循 **Agent-friendly CLI** 设计规范（非交互优先、分层 `--help` 与示例、`--stdin` 管道、幂等写入、`--dry-run` 预览、`--json` 结构化输出）。

## 特性

- **零外部依赖**：仅使用 Python 3 标准库，克隆即用，无后台常驻进程。
- **安全可逆**：仅在 `hosts` 内维护带起止标记（`# >>> adblock-cli start`）的独立区块，首次写入前自动生成 `hosts.adblock.bak` 备份，`disable --yes` 撤回规则。Windows 系统文件被占用时，可在下次重启时完成撤回。
- **远程规则订阅 (`sync`)**：内置 `stevenblack`、`anti-ad` 开源规则预设，也支持自定义 `--url`，自动解析标准 hosts、纯域名列表及 `||domain^` 规则并去重。
- **白名单保护 (`allow`)**：被加入白名单的域名永不被 `apply` 拦截，更新大规则库也不会误伤。
- **AI Agent 与脚本友好**：所有子命令支持 `--help` 示例、`--json`、非交互标志、快速且带示例的报错，以及重复执行安全的幂等语义。

## 快速上手（Windows）

### 1. 查看状态与预览（无需管理员权限）
```powershell
python adblock.py status
python adblock.py apply --dry-run
```

### 2. 订阅开源规则库（可选，从 15 条起步规则扩展到上万条）
```powershell
# 查看内置预设
python adblock.py sync --list-presets

# 预览订阅效果（不修改文件）
python adblock.py sync --preset anti-ad --dry-run

# 实际拉取并合并到本地 rules.txt
python adblock.py sync --preset anti-ad
```

### 3. 写入系统 `hosts` 并刷新 DNS（需以管理员身份运行 PowerShell）
```powershell
python adblock.py apply --yes --flush-dns
```

### 4. 白名单放行
```powershell
# 放行被误伤的域名后重新 apply
python adblock.py allow --domain example.com
python adblock.py apply --yes --flush-dns
```

### 5. 一条命令关闭拦截

在项目目录中以管理员身份打开 PowerShell，执行一次即可。

```powershell
python adblock.py disable --yes --flush-dns
```

| 返回状态 | 含义和下一步 |
| :--- | :--- |
| `disabled` | 已移除本工具写入的规则。可查看 `dns_flushed` 确认 DNS 缓存是否已刷新。 |
| `unchanged` | 未找到需要撤回的规则，无需重复执行。 |
| `pending_reboot` | 已安排在下次启动时替换文件，当前规则仍在生效。保存工作后选择 Windows 的「重启」。 |

当 Windows DNS 客户端等进程占用系统 `hosts`，导致可读但无法写入（错误码 32）时，工具会备份现有文件，校验移除托管区块后的副本，再调用 [Windows MoveFileExW](https://learn.microsoft.com/zh-cn/windows/win32/api/winbase/nf-winbase-movefileexw) 安排重启替换。工具不会结束进程或自动重启电脑。备份位置见 `backup_file`。

**等待重启期间请勿编辑 `hosts` 或删除暂存文件。** 重启时将使用执行命令时生成的副本，后续编辑可能被覆盖。此时重复运行 `disable` 会提示仍在等待重启，`apply` 会暂停写入。重启后执行 `python adblock.py status`，确认 `status: disabled` 且 `applied_count: 0`。

- 仅预览可用 `disable --dry-run`。需要在占用时直接报错，可加 `--no-reboot-fallback`。
- 只有 Windows 系统 `hosts` 支持重启撤回。其他路径、权限不足或无法读取原文件时不会安排替换。
- 脚本调用可使用 `--json`。请检查 `status` 和 `reboot_required`，登记成功不代表规则已经移除。

## 子命令一览

| 命令 | 说明 | 示例 |
| :--- | :--- | :--- |
| `status` | 查看规则数、白名单数与同步状态 | `python adblock.py status --json` |
| `list` | 列出当前拦截域名（`--effective` 排除白名单） | `python adblock.py list --effective` |
| `add` | 手动或通过 `--stdin` 管道添加广告域名 | `python adblock.py add --domain doubleclick.net` |
| `remove` | 从规则文件移除指定域名 | `python adblock.py remove --domain doubleclick.net` |
| `allow` | 管理白名单（添加 / `--remove` / `--list`） | `python adblock.py allow --domain good.example.com` |
| `sync` | 拉取并合并远程开源规则列表 | `python adblock.py sync --preset stevenblack` |
| `apply` | 预览（`--dry-run`）或幂等写入（`--yes`）`hosts` | `python adblock.py apply --yes --flush-dns` |
| `disable` | 预览或一键移除托管区块，还原 `hosts` | `python adblock.py disable --yes --flush-dns` |

## 能力边界说明

| 广告类型 | 是否支持 | 说明 |
| :--- | :--- | :--- |
| 第三方广告联盟横幅 / 悬浮广告 | ✅ 支持 | 通过把独立广告域名解析到 `0.0.0.0` 直接拦截 |
| 软件内嵌的联网广告 / 追踪上报 | ✅ 支持 | 全系统生效，零后台内存占用 |
| 主站同域名广告（视频贴片、信息流推广） | ❌ 不支持 | 需搭配浏览器扩展（如 uBlock Origin）按路径/元素屏蔽 |
| 本地软件进程画出的右下角弹窗 | ❌ 不支持 | 需关闭软件推送/开机项或卸载对应 `.exe` |

## 运行测试

所有测试均在临时目录和本地 Mock HTTP 服务中运行，绝不修改本机真实 `hosts`：

```powershell
python test_adblock.py
```

## License

[MIT](LICENSE)
