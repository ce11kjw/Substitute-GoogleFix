# Substitute · Google 通行密钥修复（HyperOS / 全应用适配）

## 解决什么问题

HyperOS 国行系统上，第三方应用（Telegram 各客户端、国产/国际支持通行密钥的 App）走 Google 密码管理工具失败有两道拦截：

1. **HyperOS 框架 OEM 锁定**
   - `config_defaultCredentialManagerHybridService` 写死为小米 `XiaomiCredentialProviderService`；
   - GMS `RemoteService` 的跨设备通行密钥被丢弃：`Remote entry being dropped as it is not from the service configured by the OEM.`；
   - 凭据选择器被 `IntentFactory.getOemOverrideComponentName` 强制指向小米界面；
   - 系统设置页过滤第三方提供者并可能回写小米配置。
2. **GMS 的 origin 白名单**
   - 很多 App（如 NagramX）声明 `CREDENTIAL_MANAGER_SET_ORIGIN` 并断言 Web origin（如 `https://telegram.org`）；
   - GMS 只信任白名单内的浏览器/特权调用方，其余报 `28442`：`Origin is not being returned as the calling app did not match the privileged allowlist`，跨设备创建报 `28433`。

## 功能

- **通行密钥兼容模式（默认「全部应用」）**
  - 「全部应用（兼容模式）」：任意断言了 Web origin 的应用，在 GMS 进程内都以本机 Chrome 的包名+签名身份交给 Google 密码管理工具，绕过 origin 白名单。覆盖全部 Telegram 客户端（官方、Nagram、NagramX、Cherrygram、AyuGram、Turkt、BGram 等）以及所有国产/国际使用 Credential Manager 断言 origin 的通行密钥应用。
  - 「仅 NagramX（严格模式）」：只放行精确包名 `fork.risin42.nagramx` 且签名证书 SHA-256 为 `1A:05:A2:30:...:4C:45:63` 的客户端，其余沿用 Google 默认策略。
  - 模式保存在 `Settings.Secure.substitute_passkey_compat_mode`（`all` / `strict`），Hook 每 2 秒刷新缓存。
- **一键写入 Google 配置**
  - 将 `credential_service_primary`、`credential_service` 设为 Google `PasswordAndPasskeyService`（仅保留 Google）；
  - 若检测到 GMS 的 `AutofillService`，同时把 `autofill_service` 设为 Google；
  - 写入前校验 GMS 通行密钥服务存在，写入后读回校验，失败自动回滚；
  - 写入前自动备份旧的三个配置项。
- **一键恢复上一次配置**
  - 主界面在存在备份时显示「恢复上一次配置」，可还原 `credential_service_primary`、`credential_service`、`autofill_service`。
- **内置 libxposed API 102 模块（随 APK 分发）**
  - `system`（system_server）：Hook `RequestSession.mHybridService` → GMS `RemoteService`；Hook `IntentFactory.getOemOverrideComponentName` → GMS `CredentialChooserActivity`。
  - `com.google.android.gms`：Hook `BeginCreateCredentialRequest.getCallingAppInfo` / `BeginGetCredentialRequest.getCallingAppInfo`，按兼容模式改写调用方身份；捕获异常回退，不崩溃。
  - `com.miui.securitycenter` 与 `com.android.settings`：拦截把 `credential_service*` / `autofill_service` 写回小米的调用。
  - `com.android.settings`：Hook `DefaultCombinedPreferenceController.getCombinedProviderInfos` 与 `DefaultCombinedPicker.setDefaultKey`，恢复第三方提供者显示与选择（Settings Hook 参考 KeyFill，Apache-2.0）。
- **主界面入口**：仅在小米/Redmi/POCO 且装有 GMS 的 Android 14+ 设备显示「Google 通行密钥修复（HyperOS）」分组。

## 安装步骤

1. **卸载旧 Substitute**（官方签名与本次 debug 签名不同，不能覆盖安装）。
2. 安装 `Substitute-GoogleFix-v1.1.0-release.apk`。
3. LSPosed 启用 **Substitute**，勾选作用域：
   - 系统框架（`system`）
   - Google Play 服务（`com.google.android.gms`）
   - 手机管家（`com.miui.securitycenter`）
   - 系统设置（`com.android.settings`）
   
   然后**重启手机**。
4. 打开 Substitute，授予 KernelSU/Shizuku 权限 →「Google 通行密钥修复（HyperOS）」→「写入并校验」。
5. 兼容模式默认已是「全部应用」；需要更严格时点「通行密钥兼容模式」切到「仅 NagramX（严格模式）」。
6. 强行停止 Telegram 客户端后重开，创建/使用通行密钥。
7. 验证日志：
   ```bash
   logcat -s SubstituteHook CredentialManager Auth.Api.Credentials
   ```
   预期看到 `RequestSession hybrid-service hook ready`、`GMS CallingAppInfo origin hook ready`、`Settings credential provider filter hook ready`、`spoofing origin caller <pkg> as com.android.chrome`；不再出现 `Remote entry being dropped`、`[28442]`、`[28433]`。

## 已知限制

- 本机仅完成编译、打包与静态校验，**未实机验证**（当前会话没有连接设备）；若 HyperOS/GMS 更新改了内部方法，LSPosed 日志会显示 `hook unavailable`。
- 「全部应用（兼容模式）」意味着任何声明 `CREDENTIAL_MANAGER_SET_ORIGIN` 的 App 都可以断言任意 origin 访问 Google 密码管理工具，这是为了兼容全部第三方通行密钥 App 而放宽的安全边界；不放心可切「仅 NagramX（严格模式）」。
- 只覆盖 Android Credential Manager 路径（Android 14+ 标准通行密钥流程）；仍使用旧 FIDO2 API 的极老应用不在覆盖范围。
- Settings 侧只 Hook 了提供者列表过滤与默认选择写入，未移植完整设置页开关/点击跳转逻辑；HyperOS 设置页 UI 可能仍有显示差异。
- GMS 设置页「无通行密钥应用」的判定未单独 Hook，需实机确认是否随上述 Hook 一并消失。
- Release APK 使用 debug 密钥签名；回滚：LSPosed 停用 Substitute 并重启，或在 Substitute 中「恢复上一次配置」。

## 致谢

Hook 点位与思路参考 [KeyFill](https://github.com/zrmugua/keyfill)（Apache-2.0）、[HyperPasskey](https://github.com/Howard20181/HyperPasskey) 与 [HyperPasskeyFix](https://github.com/Chenyu550/HyperPasskeyFix) 的公开实现；本项目代码为独立编写（Settings 两处 Hook 适配自 KeyFill）。
