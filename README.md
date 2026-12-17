# SignerTools

SignerTools 是用 Rust 和 GPUI 开发的 Android 桌面签名工具，支持单个和批量签名 APK、AAB、独立验签及签名配置管理。首版范围和平台支持见 [项目计划书](项目计划书.md)。

## 本地运行

开发环境需要 JDK 和 Android SDK Build Tools。将 `SIGNERTOOLS_JAVA_HOME` 指向含有 `bin/java`、`bin/jarsigner`、`bin/keytool` 的 JDK 目录，将 `SIGNERTOOLS_BUILD_TOOLS` 指向含有 `lib/apksigner.jar` 和 `zipalign`（Windows 下为 `zipalign.exe`）的 Build Tools 版本目录。

在 Windows 上，使用配置了 MSVC 和 Windows SDK 的开发终端。从项目根目录执行下面的命令，调试版会调用源码目录里的随包工具。

```powershell
$tools = (Resolve-Path .\tools\windows-x64).Path
$env:SIGNERTOOLS_JAVA_HOME = Join-Path $tools 'java'
$env:SIGNERTOOLS_BUILD_TOOLS = Join-Path $tools 'android'
cargo run --locked
```

应用默认从可执行文件旁的 `tools/java` 和 `tools/android` 加载签名工具。macOS 上的 `tools` 目录放在应用包内可执行文件旁。开发环境变量在调试构建中生效。

## Windows x64 安装包

准备 Rust、MSVC、Windows SDK 和 Inno Setup 7。在 Windows PowerShell 5.1 或 PowerShell 7 中，从项目根目录执行：

```powershell
.\packaging\windows\Build-WindowsInstaller.ps1
```

脚本会构建 x64 release，并直接使用仓库中的 [`tools/windows-x64`](tools/windows-x64)。`android` 包含 Android SDK Build Tools `36.0.0` 的 `apksigner` 和 `zipalign`，`java` 包含从 Eclipse Temurin `21.0.13.1+2` 生成的运行环境。Inno Setup 安装在自定义位置时，可用 `-InnoSetupCompiler` 指向 `ISCC.exe`。

打包脚本会缓存并校验 Temurin 对应源码包。打包结束时会打印 `target/dist` 的完整路径，以及未签名的 `SignerTools-<版本>-windows-x64-setup.exe`、SHA-256 校验文件和 Temurin 对应源码包的位置。发布安装包时，请同时提供这两份配套文件。

在安装向导中勾选「创建桌面快捷方式」，可为当前用户创建使用 SignerTools 图标的桌面入口。

在没有现有 SignerTools 安装的账户中，可用以下命令验证安装、启动与卸载。传入测试 APK 和 AAB 还会用已安装的工具实测签名和验签。

```powershell
.\packaging\windows\Test-WindowsInstaller.ps1 `
  -InstallerPath .\target\dist\SignerTools-0.1.0-windows-x64-setup.exe `
  -ApkFixture .\target\signing-fixtures\unsigned.apk `
  -AabFixture .\target\signing-fixtures\unsigned.aab
```

## 签名流程

1. 在「签名管理」导入或新建 JKS、PKCS#12 密钥库。导入时必填 `storePassword`、`keyAlias` 和 `keyPassword`。可先填写 `storePassword`，再读取并选择密钥库中的 `keyAlias`。验证通过后会保存签名配置和凭据。
2. 使用每份配置旁的「签名模式」为 APK 选择自动或自定义。自动模式根据 APK 的兼容性选择 v1、v2、v3。自定义模式可以单独勾选 v1–v4。v4 需要同时启用 v2 或 v3，并生成同名的 `.apk.idsig` 文件。AAB 使用 JAR 签名。
3. 在「签名」拖入或选择一个或多个 APK、AAB，再选择签名配置。签名直接使用已保存的凭据。点「移除」可把文件移出队列，点「清空列表」可移除整个队列。
4. 点击「开始签名」。如果还没选输出目录，应用会先让你选择目录，选定后继续签名。应用逐个验证文件后才写入签名产物，给同名输出自动加编号，并保留输入文件。

在「验签」页可以直接拖入一个 APK 或 AAB，查看验签结果和证书指纹，再点「关闭当前文件」清空结果。验签详情支持逐项复制或「复制全部」，勾选「大写」「添加 : 号」可调整指纹显示格式；AAB 的签名者警告会收拢为一条可展开的卡片。拖入 JKS 或 keystore 密钥库时，输入 storePassword 可查看其中的证书与私钥条目信息。

创建时需要配置名称、密钥库格式、`storePassword`、`keyAlias` 和有效期。JKS 可设置独立的 `keyPassword`，PKCS#12 使用与 `storePassword` 相同的 `keyPassword`。有效期默认 25 年。姓名或通用名称、组织单位、组织、城市、省份或州、国家或地区代码均可选。通用名称留空时使用配置名称。创建时可另存一份密钥库，证书详情中也可查看应用保存的路径。

签名配置和密钥库保存在可执行文件旁的 `./data/keystores`，该位置需要写入权限。首次启动会把旧版目录中的数据复制到新位置。应用通过系统凭据存储保存 `storePassword` 和 `keyPassword`。如果旧配置从未保存凭据，可点击「更新凭据」验证并保存。

项目源码采用 [MIT 许可证](LICENSE)。
