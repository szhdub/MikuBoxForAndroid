# 零安装 WARP 工具链

仅依赖 Python 3 标准库（本机已存在 `E:\Software\Python\python.exe`），不需要 pip、JDK、Android SDK、Go、NDK、BouncyCastle。

与移植到 MikuBox 的 Kotlin 代码（`app/src/main/java/top/nkbe/mikubox/warp/`）共用同一套算法与协议：
BLAKE2s、X25519、HKDF、ChaCha20-Poly1305、WireGuard Noise_IK 握手与 mac1 校验、AmneziaWG junk 回退。

## 直接运行

```powershell
python tools\warp_tool.py verify
python tools\warp_tool.py identity --out tools\out
python tools\warp_tool.py find --out tools\out
python tools\warp_tool.py config --identity tools\out\warp_identity.json --endpoint 162.159.192.1:2408 --out tools\out
```

也可以双击 `tools\warp_tool.bat` 进入菜单。

## 输出

- `tools\out\warp_identity.json`：私钥、公钥、reserved 三字节、license、device_id、token、IPv4/IPv6、默认 endpoint。
- `tools\out\warp.conf`：可直接导入任意 WireGuard / WARP 客户端的标准配置文件（含 Reserved）。
- `tools\out\warp_endpoints.json`：探测到的可用端点（按丢包率、延迟排序）。

## 常用参数

```powershell
# 全端口 + 更高并发 + 更长超时
python tools\warp_tool.py find --all-ports --concurrency 64 --timeout 1800 --attempts 3 --out tools\out

# 指定自己的 IP 列表文件和端口
python tools\warp_tool.py find --ranges my_ranges.txt --ports 2408,500,1701,4500 --out tools\out

# 直接以 AmneziaWG junk 模式探测
python tools\warp_tool.py find --junk --out tools\out
```

IP 列表每行支持 `CIDR`、`IP`、`IP:PORT`、`[IPv6]:PORT`，`#` 开头为注释。

## 与 Kotlin 移植版的关系

- 生成身份：`WarpApi.kt` ↔ `warp_tool.py identity`
- 查找端点：`WarpEndpointFinder.kt` + `WarpCrypto.kt` ↔ `warp_tool.py find`
- 协议验证：`tools\warp_verify.py` 提供 RFC 7693 / 7748 / 8439 测试向量

无 Android Studio 时，先用本工具生成 `warp.conf` 与端点，再导入手机上已有的 WireGuard/WARP 客户端即可；
Kotlin 移植代码已写入仓库，后续在具备 Android SDK 的环境可直接编译进 MikuBox。
