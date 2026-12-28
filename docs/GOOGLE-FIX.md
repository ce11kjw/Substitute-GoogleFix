# Substitute · Google 通行密钥修复（HyperOS / Telegram）

## 这次解决的是什么

从对话记录与日志看，NagramX（Telegram 第三方客户端）走 Google 密码管理工具失败有两道拦截：

1. **HyperOS 框架层 OEM 锁定**
   - `config_defaultCredentialManagerHybridService` 写死为 `com.miui.passwords/...XiaomiCredentialProviderService`；
   - `Config_primaryCredentialProviderService` 只有小米；
   - GMS 的 `RemoteService` 返回跨设备通行密钥时被系统丢弃：
     `Remote entry being dropped as it is not from the service configured by the OEM.`
   - 凭据选择器也被 `IntentFactory.getOemOverrideComponentName` 强制指向小米界面。
2. **GMS 的 origin 白名单**
   - NagramX 声明了 `CREDENTIAL_MANAGER_SET_ORIGIN` 并断言 `origin = https://telegram.org`；
   - GMS 认为 `fork.risin42.nagramx` 不在受信任浏览器白名单，报 `28442`：
     `Origin is not being returned as the calling app did not match the privileged allowlist`，
     同时跨设备创建报 `28433`。

## 交付内容

- `Substitute-GoogleFix-v1.1.0-release.apk`：建议安装的 Release 版（约 2.7 MB，debug 密钥签名）。
- `Substitute-GoogleFix-v1.1.0-debug.apk`：调试版（体积大，仅备用）。
- `substitute-google-fix.patch`：相对上游 `Crabapple23/Communication-Key-Management` 的完整源码补丁。
- 源码位于 `../substitute/`（已包含修改，可直接 `./gradlew :manager:assembleRelease` 重新构建）。

## 改了什么

1. **内置 libxposed API 102 模块**（`SubstituteHook.java`，随 APK 一起分发）
   - system_server（作用域 `system`）：
     - Hook `RequestSession` 构造器，把 `mHybridService` 改指向
       `com.google.android.gms/.auth.api.credentials.credman.service.RemoteService`；
     - Hook `IntentFactory.getOemOverrideComponentName`，将 OEM 选择器改为 GMS `CredentialChooserActivity`。
   - GMS（作用域 `com.google.android.gms`）：
     - Hook `BeginCreateCredentialRequest.getCallingAppInfo` 与
       `BeginGetCredentialRequest.getCallingAppInfo`：当调用包是 Telegram/Nagram 系且带断言 origin 时，
       用本机 Chrome 的 `SigningInfo` 与包名重新构造 `CallingAppInfo`，使 GMS 的受信任调用方白名单放行。
   - 手机管家（作用域 `com.miui.securitycenter`）：
     - 拦截对 `credential_service` / `credential_service_primary` / `autofill_service` 的小米回写。
2. **主界面新增「Google 通行密钥修复（HyperOS）」卡片**
   - 一键把 `credential_service_primary` 与 `credential_service` 都写为
     `com.google.android.gms/...PasswordAndPasskeyService`（仅保留 Google），并读回校验；
   - 同时读取 `cmd overlay lookup android android:string/config_defaultCredentialManagerHybridService` 展示给用户。
3. 其他：`gradle.properties` 增加 `android.overridePathCheck=true`（仅解决 Windows 中文路径构建问题）。

## 安装步骤

1. **卸载已安装的旧 Substitute**（官方签名与本次 debug 签名不同，不能覆盖安装；原设置只有主题/授权模式，会重置）。
2. 安装 `Substitute-GoogleFix-v1.1.0-release.apk`。
3. 打开 LSPosed 管理器 → 启用 **Substitute** 模块，勾选作用域：
   - 系统框架（`system`）
   - Google Play 服务（`com.google.android.gms`）
   - 手机管家（`com.miui.securitycenter`）
   
   然后**重启手机**（至少需要重启 system_server，直接重启最稳）。
4. 打开 Substitute，授予 KernelSU/Shizuku 权限 → 点击「**Google 通行密钥修复（HyperOS）**」→「**写入并校验**」。
   - 提示中 hybrid 资源仍显示 `com.miui.passwords/...` 是正常的：Hook 不改写静态资源，而是在运行时把每个 `RequestSession` 的 hybrid 服务改走 GMS `RemoteService`。
5. 强行停止 NagramX（Telegram）后重新打开 → 设置里「添加通行密钥」或登录页使用通行密钥。
6. 验证日志（root）：
   ```bash
   logcat -s SubstituteHook CredentialManager Auth.Api.Credentials
   ```
   预期能看到 `RequestSession hybrid-service hook ready`、`GMS CallingAppInfo origin hook ready`、`spoofing origin caller fork.risin42.nagramx as com.android.chrome`；不再出现 `Remote entry being dropped`、`[28442]`、`[28433]`。

## 已知限制与回滚

- 该 APK 在本机完成了编译、打包与静态校验，但**未在手机上实机验证**（当前会话没有连接设备）；若 HyperOS/GMS 后续版本改了内部方法名，LSPosed 日志会显示 `hook unavailable`，需要按新版本适配。
- GMS 的「伪装成 Chrome」只对包名含 telegram/nagram/nekogram/turrit/cherrygram 等特征且断言了 origin 的客户端生效；官方 Telegram 不使用断言 origin 的路径，不受影响。
- 安全提示：伪装受信任浏览器意味着这些 Telegram 第三方客户端可代表 `https://telegram.org` 发起通行密钥请求，请只在自己信任的设备/客户端环境使用。
- 回滚：在 LSPosed 中停用 Substitute 并重启；在 Substitute 中切回小米或「全部清除」即可恢复原来的提供者。
