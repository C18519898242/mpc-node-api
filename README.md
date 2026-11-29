# mpc-node-api

单个 MPC 节点的 Go HTTP 服务，支持 **CMP（secp256k1 ECDSA）**、**FROST-Ed25519** 与 **CIRCL `tss/rsa`（RSA 门限签名 / RSA-OAEP 解密）** 分布式建钥、签名与解密，同时提供密钥分片刷新、扩缩容复制、跨集群加密迁移、单节点分片备份、紧急恢复（ERS）、三节点助记词钱包、MySQL/SQLite 存储加密及移动端嵌入式出站节点支持。

配套 Go 客户端 SDK 参见 [go-mpc-sdk](../go-mpc-sdk)。

### 专题文档导航

| 文档 | 内容说明 |
| --- | --- |
| [Docker 多节点部署](docs/deployment.md) | 三节点及以上容器编排、持久化卷、REST HTTPS 反向代理与自签配置 |
| [MPC mTLS 使用说明](docs/mtls/README.md) | 节点间 TLS 1.3 双向认证证书签发与 SAN 规则 |
| [移动端节点说明](docs/mobile-nodes.md) | 一个出站连接的嵌入式节点 + 两个服务端的本地模拟与 Android 接入边界 |
| [助记词钱包和本地测试 RSA](docs/mnemonic-wallet.md) | 三节点统一助记词钱包创建、备份获取与本地测试包装公钥 |
| [紧急恢复说明（ERS）](docs/emergency-recovery.md) | 离线恢复完整私钥与 chain code 的配置、证明方案、调用示例与限制 |
| [安全设计](docs/security-design.md) | 节点密码学边界、认证隔离与存储安全设计 |

---

## 目录

- [核心能力总览](#核心能力总览)
- [代码与工具结构](#代码与工具结构)
- [快速启动与联调](#快速启动与联调)
  - [环境要求](#环境要求)
  - [Docker Desktop 三节点联调](#docker-desktop-三节点联调)
  - [Windows 原生三节点联调与冒烟测试](#windows-原生三节点联调与冒烟测试)
  - [单节点启动与健康检查模式](#单节点启动与健康检查模式)
- [核心配置参考](#核心配置参考)
  - [顶层配置字段](#顶层配置字段)
  - [SQLite 与 MySQL 存储配置](#sqlite-与-mysql-存储配置)
    - [使用 SQLite 存储（默认）](#使用-sqlite-存储默认)
    - [配置与使用 MySQL 存储](#配置与使用-mysql-存储)
    - [从 SQLite 迁移至 MySQL](#从-sqlite-迁移至-mysql)
  - [安全机制（API Key / TLS / 主密钥与分片加密）](#安全机制api-key--tls--主密钥与分片加密)
  - [运行时机制（会话回收 / 重试 / 脱敏日志）](#运行时机制会话回收--重试--脱敏日志)
- [REST API 参考](#rest-api-参考)
  - [通用约定（版本、协议发现与 MPC 会话头）](#通用约定版本协议发现与-mpc-会话头)
  - [接口速查表](#接口速查表)
  - [ECDSA（CMP / secp256k1）](#ecdsa-cmp--secp256k1)
  - [FROST-Ed25519](#frost-ed25519)
  - [RSA 门限建钥、签名与解密](#rsa-门限建钥签名与解密)
  - [密钥生命周期管理（刷新 / 复制 / 删除 / 预签名库存）](#密钥生命周期管理刷新--复制--删除--预签名库存)
  - [密钥导出、备份与紧急恢复](#密钥导出备份与紧急恢复)
- [开发与测试](#开发与测试)

---

## 核心能力总览

| 能力 | ECDSA (`secp256k1`) | FROST (`Ed25519`) | RSA 签名 (`usage: "sign"`) | RSA 解密 (`usage: "decrypt"`) |
| --- | :---: | :---: | :---: | :---: |
| 分布式建钥 | ✅ | ✅ | ✅（2048/3072/4096） | ✅（2048/3072/4096） |
| 非硬化 BIP32 派生 | ✅ | ✅ | — | — |
| 在线门限签名 | ✅（含 `partial`） | ✅（含 `partial`） | ✅（PKCS#1 v1.5 / PSS） | ❌ |
| 批量预签名 / 单机消费 | ✅（1~8 份） | ✅（1~8 份） | — | — |
| 门限解密（RSA-OAEP） | — | — | ❌ | ✅ |
| 分片刷新（`reshare`） | ✅ | ✅ | ❌ | ❌ |
| 复制到新分片组（`keycopy`） | ✅ | ✅ | ❌ | ❌ |
| 跨集群导出/导入（`exportkey` / `importkey`） | ✅ | ✅ | ✅（全员参与，不改门限） | ❌ |
| 外部密钥离线拆分导入 | — | — | ✅（双安全素数） | ❌ |
| 单节点分片备份（`exportkeyshare` / `importkeyshare`） | ✅ | ✅ | ❌ | ❌ |
| 紧急恢复数据（`recoverydata` / ERS） | ✅ | ✅ | ❌ | ❌ |
| 三节点助记词钱包（`POST /wallets`） | ✅（协同创建） | ✅（协同创建） | ❌ | ❌ |
| 删除本地分片（`DELETE /key/{keyID}`） | ✅ | ✅ | ✅ | ✅ |

---

## 代码与工具结构

- `main.go`：解析 `-config` 参数并启动节点服务，未传 `-config` 时仅启动健康检查服务。
- `internal/config`：加载并校验节点 JSON 配置、地址合法性、数据库配置、TLS 与相对路径解析。
- `internal/node`：单节点 REST 服务、MPC mTLS 对端通信、CMP / FROST / CIRCL RSA 协议调度、会话管理、导出/恢复与嵌入式移动端实现。
- `internal/keystore`：SQLite 与 MySQL 持久化存储、主密钥（MK）封装、HKDF 分片/预签名加密及表结构自动升级。
- `internal/recovery`：紧急恢复（ERS）加密包与公开可验证证明生成。
- `internal/peertls`：节点间 mTLS 证书签发与校验工具。
- `mobile/`：面向移动端的 Go 绑定入口（如 Android / gomobile）。
- `cmd/`：配套命令行工具：
  - `cmd/mpc-certgen`：生成本地测试 mTLS 证书。
  - `cmd/mpc-wrapkeygen`：生成 `keyTransfer` 使用的 4096 位 RSA 包装密钥对。
  - `cmd/mpc-recovery`：离线验证、合并恢复数据并还原根私钥与 chain code（`combine` / `validate` / `recover`）。
  - `cmd/mobile-sim`：移动端节点本地联调模拟器。
- `configs/` 与 `scripts/`：三节点、Docker、MySQL 及移动端测试配置与启动/冒烟脚本。

---

## 快速启动与联调

### 环境要求

- **Go 1.25** 或更高版本（参见 [go.mod](go.mod)）。
- 如使用 Docker 联调，需安装 Docker Desktop（Linux 容器模式）。

### Docker Desktop 三节点联调

在 Docker Desktop 的 Linux 容器模式下，从仓库根目录运行，沿用 Windows 联调的 mTLS 证书和三节点主密码环境变量：

```powershell
if (!(Test-Path certs/mpc-dev/ca.crt)) { .\scripts\gen-mpc-certs.ps1 }
. .\certs\mpc-master-passwords.ps1
docker compose up --build -d --wait
docker compose ps
```

首次使用且还没有 `certs/mpc-master-passwords.ps1` 时，可先执行以下命令生成三份独立主密码（后续重启保留该文件即可）：

```powershell
New-Item -ItemType Directory -Force certs | Out-Null
if (!(Test-Path certs/mpc-master-passwords.ps1)) {
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        1..3 | ForEach-Object {
            $bytes = [byte[]]::new(32)
            $rng.GetBytes($bytes)
            '$env:MPC_NODE_{0}_MASTER_PASSWORD = "{1}"' -f $_, [Convert]::ToBase64String($bytes)
        } | Set-Content -Encoding ascii certs/mpc-master-passwords.ps1
    } finally {
        $rng.Dispose()
    }
}
```

| 节点 | 本机 REST | 容器内网 MPC mTLS | SQLite 路径 |
| --- | --- | --- | --- |
| 1 | `http://127.0.0.1:8081` | `node-1:9000` | `data/docker/node-1/node.sqlite` |
| 2 | `http://127.0.0.1:8082` | `node-2:9000` | `data/docker/node-2/node.sqlite` |
| 3 | `http://127.0.0.1:8083` | `node-3:9000` | `data/docker/node-3/node.sqlite` |

- 宿主机仅发布回环 REST 端口，容器通过 Compose 内网进行 mTLS 通信。三个容器共用同一镜像，开发 API Key 来自 `configs/dev-api-keys.json`，节点配置位于 `configs/docker/node-*.json`（启用 `allowNonLoopbackREST` 允许监听容器网卡，同时强制要求 API Key）。
- 如需与原生进程同时运行，可通过环境变量 `MPC_NODE_1_REST_PORT`、`MPC_NODE_2_REST_PORT`、`MPC_NODE_3_REST_PORT` 覆盖宿主机映射端口。
- 停止容器运行 `docker compose down`，SQLite 数据会保留在 `data/docker`。

### Windows 原生三节点联调与冒烟测试

首次运行先生成证书，然后启动默认三节点（使用 `configs/node-*.json`，按 `Ctrl+C` 停止）：

```powershell
.\scripts\gen-mpc-certs.ps1
.\scripts\dev-up.ps1
```

| 节点 | REST 端口 | MPC HTTP/mTLS 端口 | 数据目录 |
| --- | ---: | ---: | --- |
| 1 | `8081` | `9081` | `data/node-1` |
| 2 | `8082` | `9082` | `data/node-2` |
| 3 | `8083` | `9083` | `data/node-3` |

默认配置已开启 REST API Key 认证与 MPC TLS 1.3 双向认证。停止节点后，可使用 `configs/dev-api-keys.json` 中的测试凭据运行冒烟测试：

```powershell
$devKeys = Get-Content -Raw configs/dev-api-keys.json | ConvertFrom-Json
$env:MPC_NODE_API_KEY_1 = $devKeys.'1'.default
$env:MPC_NODE_API_KEY_2 = $devKeys.'2'.default
$env:MPC_NODE_API_KEY_3 = $devKeys.'3'.default
.\scripts\dev-up.ps1 -Smoke
```

`-Smoke` 会启动三节点，使用同一个随机 `sessionId` 并发调用旧版 `POST /v1/keygen`，轮询 `GET /v1/sessions/{sessionId}`，校验三节点均成功并返回一致的压缩公钥后退出。仅限本地测试使用。

### 单节点启动与健康检查模式

- **指定配置文件启动单节点**（配置中的相对路径均以配置文件所在目录为基准）：

```powershell
go run . -config configs/node-1.json
```

- **仅运行健康检查服务**（不传 `-config` 时默认监听 `127.0.0.1:8080`，可通过 `MPC_NODE_HTTP_ADDR` 修改）：

```powershell
go run .
curl http://127.0.0.1:8080/healthz
# 预期返回：{"status":"ok"}
```

---

## 核心配置参考

### 顶层配置字段

完整配置结构定义在 [internal/config/config.go](internal/config/config.go)：

| JSON 字段 | 说明 |
| --- | --- |
| `partyId` | 节点唯一标识（如 `"1"`、`"2"`、`"3"`），需为合法非空编码。 |
| `restAddr` | REST 监听地址（默认仅允许回环地址，如 `"127.0.0.1:8081"`）。 |
| `allowNonLoopbackREST` | 为 `true` 时允许 `restAddr` 绑定非回环 IP，**必须同时配置有效的 `restAuth.apiKeys`**。 |
| `mpcAddr` | 节点间 MPC 协议通信监听地址；配置 `mpcTLS` 后允许绑定非回环地址。 |
| `dataDir` | 本地 SQLite（`node.sqlite`）及旧版密钥文件存放目录；相对路径以配置文件目录为基准。 |
| `database` | 数据库配置；省略或 `driver: "sqlite"` 时使用 SQLite，设为 `"mysql"` 时启用 MySQL。 |
| `peers` | 服务端对端节点映射 `{"<partyId>": "<host:port>"}`；启用 `mpcTLS` 时可使用域名。 |
| `mobilePeers` | 移动端出站节点映射 `{"<partyId>": "<applicationID>"}`，需启用 `mpcTLS` 与对应应用的 `restAuth`。 |
| `legacyFrostPlayers` | 若调整了已有旧版 FROST 分片节点的 `peers`，在此指定原玩家列表（如 `["1","2","3"]`）。 |
| `mpcTLS` | 节点间 TLS 1.3 双向认证配置：`caFile`、`certFile`、`keyFile`。 |
| `restTLS` | REST 接口 HTTPS 证书配置：`certFile`、`keyFile`（最低 TLS 1.2）。 |
| `restAuth` | REST API Key 列表（`apiKeys`，含 `applicationID`、`sha256`、`rsaDecryption`）。 |
| `encryptorMasterPasswordEnv` | 存放节点主密码的环境变量名（如 `"MPC_NODE_1_MASTER_PASSWORD"`）。 |
| `keyTransfer` | 导出/导入密钥与分片备份配置：`exportEnabled`、`wrappingPrivateKeyFile`、`exportWrappingKeys`。 |
| `emergencyRecovery` | 紧急恢复配置：`enabled`（默认 `false`）与可信 RSA 公钥白名单 `publicKeys`。 |
| `walletBackup` | 三节点助记词钱包备份配置：`publicKey`（固定公钥）与 `allowRequestPublicKeys`。 |

### SQLite 与 MySQL 存储配置

| 对比项 | SQLite（默认） | MySQL（`8.4.13` 已验证） |
| --- | --- | --- |
| 适用节点 | 服务端节点、移动端嵌入式节点 | 仅服务端节点（移动端不支持） |
| 启用方式 | 省略 `database` 或 `"driver": "sqlite"` | `"database": {"driver": "mysql", ...}` |
| `dataDir` 要求 | **必填**（存放 `node.sqlite`） | 可省略 |
| `encryptorMasterPasswordEnv` | 推荐配置（未配置且库无 MK 时以明文模式运行） | **强制必填**（未配置拒绝启动） |
| 节点隔离机制 | 每节点独立 `node.sqlite`，通过 `node_owner` 绑定 `partyId` | 每节点独立数据库（`dbName`），通过 `node_owner` 绑定 `partyId` |
| 仓库参考配置 | `configs/node-1.json` ~ `node-3.json` | `configs/mysql/node-1.json` ~ `node-3.json` |

#### 使用 SQLite 存储（默认）

1. **配置方式**：省略 `database` 字段，或显式指定 `"driver": "sqlite"`（此时不可设置 `addr`、`user`、`passwordEnv`、`dbName`、`dsnEnv`、`tlsMode`、`caFile` 等 MySQL 字段），并配置 `dataDir`。相对路径以配置文件所在目录为基准。

```json
{
  "partyId": "1",
  "restAddr": "127.0.0.1:8081",
  "mpcAddr": "127.0.0.1:9081",
  "dataDir": "../data/node-1",
  "encryptorMasterPasswordEnv": "MPC_NODE_1_MASTER_PASSWORD"
}
```

   如需显式声明驱动，可写为：

```json
{
  "dataDir": "../data/node-1",
  "database": {
    "driver": "sqlite"
  }
}
```

2. **自动初始化与权限**：启动时节点会自动创建 `dataDir`（权限 `0700`）与 `<dataDir>/node.sqlite`（权限 `0600`），设置 `PRAGMA busy_timeout = 5000`，自动建表并升级旧库结构，同时在 `node_owner` 表写入当前 `partyId`（若尝试用其他 `partyId` 打开同一库会报错退出）。
3. **启动节点**：

```powershell
# 推荐：注入三节点主密码环境变量后启动（未配置密码且库内无 MK 时保留开发明文模式）
. .\certs\mpc-master-passwords.ps1
.\scripts\dev-up.ps1

# 或启动单个 SQLite 节点
go run . -config configs/node-1.json
```

> 移动端嵌入式节点固定使用本地 SQLite（`internal/config.ValidateEmbedded` 会拒绝 `"mysql"`）。

#### 配置与使用 MySQL 存储

仅服务端节点支持 MySQL。开启 MySQL 时可省略 `dataDir`，但**必须**设置 `encryptorMasterPasswordEnv`。

**`database` 配置字段说明**：

| 字段 | 说明 |
| --- | --- |
| `driver` | 固定设为 `"mysql"`。 |
| `addr` / `user` / `passwordEnv` / `dbName` | 结构化连接字段（与 `dsnEnv` **二选一**，不可混用或同时留空）。`dbName` 仅允许 `^[A-Za-z0-9_]{1,64}$`，且不同 `partyId` 必须使用各自独立的数据库。 |
| `dsnEnv` | 存放完整 MySQL DSN 的环境变量名（DSN 须包含每节点独立的库名；驱动层会强制关闭 `AllowAllFiles`、`AllowCleartextPasswords`、`MultiStatements` 并锁定 `autocommit=1`）。 |
| `tlsMode` | TLS 校验模式：省略时默认等同 `"true"`（校验服务器证书）；`"preferred"` 允许服务端未开 TLS 时回退明文（仅限本机调试）；另支持 `"skip-verify"` 与 `"false"`。 |
| `caFile` | 可选自定义 PEM CA 证书路径（相对路径以配置文件目录为基准）；配置 `caFile` 时 `tlsMode` 仅可省略或设为 `"true"`，强制 TLS 1.2+ 且禁止明文回退。 |

**方式 1：结构化字段配置（推荐）**

- 生产/远程 TLS 示例（`tlsMode` 省略或 `"true"`，使用自定义 CA 时附加 `caFile`）：

```json
{
  "partyId": "1",
  "encryptorMasterPasswordEnv": "MPC_NODE_1_MASTER_PASSWORD",
  "database": {
    "driver": "mysql",
    "addr": "10.0.1.10:3306",
    "user": "mpc_node_1",
    "passwordEnv": "MPC_NODE_MYSQL_PASSWORD",
    "dbName": "mpc_node_1",
    "tlsMode": "true",
    "caFile": "../certs/mysql-ca.pem"
  }
}
```

- 本机调试示例（`configs/mysql/node-1.json` 使用 `"tlsMode": "preferred"` 连接本机 `127.0.0.1:3306`）：

```json
{
  "encryptorMasterPasswordEnv": "MPC_NODE_1_MASTER_PASSWORD",
  "database": {
    "driver": "mysql",
    "addr": "127.0.0.1:3306",
    "user": "root",
    "passwordEnv": "MPC_NODE_MYSQL_PASSWORD",
    "dbName": "mpc_node_1",
    "tlsMode": "preferred"
  }
}
```

**方式 2：通过 `dsnEnv` 环境变量传入完整 DSN**

```json
{
  "partyId": "1",
  "encryptorMasterPasswordEnv": "MPC_NODE_1_MASTER_PASSWORD",
  "database": {
    "driver": "mysql",
    "dsnEnv": "MPC_NODE_1_MYSQL_DSN",
    "tlsMode": "true"
  }
}
```

```powershell
$env:MPC_NODE_1_MYSQL_DSN = "mpc_node_1:P@ss0wrd@tcp(127.0.0.1:3306)/mpc_node_1"
```

**启动与使用步骤**：

1. **预先为每个节点创建独立空库**（节点不会自动 `CREATE DATABASE`）：

```powershell
docker exec mysql-local mysql -uroot -pP@ss0wrd -e "CREATE DATABASE IF NOT EXISTS mpc_node_1; CREATE DATABASE IF NOT EXISTS mpc_node_2; CREATE DATABASE IF NOT EXISTS mpc_node_3;"
```

2. **注入数据库凭据与主密码环境变量，并启动节点**：

```powershell
$env:MPC_NODE_MYSQL_PASSWORD = "P@ss0wrd"
. .\certs\mpc-master-passwords.ps1

# 启动 MySQL 三节点联调
.\scripts\dev-up.ps1 -Configs configs/mysql/node-1.json,configs/mysql/node-2.json,configs/mysql/node-3.json

# 或启动单个 MySQL 节点
go run . -config configs/mysql/node-1.json
```

**关键约束与自动初始化行为**：
- **表结构与隔离校验**：节点启动时校验 `autocommit=1`，使用 `utf8mb4_0900_bin`（区分大小写及尾随空格）建表并自动升级旧版 `utf8mb4_bin` 表，同时检查 `node_owner` 防止多节点混用同一库。
- **强制主密钥加密**：MySQL 模式下缺少 `encryptorMasterPasswordEnv` 会在监听端口前拒绝启动，且首次写入即加密落库；若目标库中已存在 `share_format = 0` 的明文私钥分片、reshare 候选或预签名记录，节点也会拒绝启动，避免通过 `UPDATE` 回填将历史明文写入 binlog（清理或迁移时需同步处理历史 binlog、备份与从库）。

#### 从 SQLite 迁移至 MySQL

**切勿直接将 SQLite 明文数据导入 MySQL**。请先为 MySQL 集群配置好主密码与全新空库并启动，再通过 API 加密迁移密钥：
- **ECDSA / FROST**：使用 `exportkey` + `importkey` 或单节点 `exportkeyshare` + `importkeyshare`。
- **RSA 签名密钥**：使用 `exportkey` + `importkey`（RSA 解密密钥不支持导出）。

### 安全机制（API Key / TLS / 主密钥与分片加密）

#### 1. REST API Key 与应用隔离

在节点配置中加入 `restAuth` 开启认证，每条凭据包含 `applicationID` 与原始凭据 UTF-8 字节的 Base64 编码 SHA-256 摘要（建议使用至少 32 字节随机值生成原始凭据）：

```json
{
  "restAuth": {
    "apiKeys": [
      {"applicationID": "wallet-a", "sha256": "<Base64 SHA-256 digest>"},
      {"applicationID": "default", "sha256": "<Base64 SHA-256 digest>", "rsaDecryption": true}
    ]
  }
}
```

- 客户端在请求头携带 `Authorization: APIKEY <原始凭据字符串>`。
- 各节点可使用不同的 API Key 串，但同一组 MPC 请求在各参与节点必须映射到相同的 `applicationID`（轮换密钥时可暂时将新旧两把 Key 绑定到同一 `applicationID`）。
- 开启认证后：`GET /healthz` 仍可匿名访问，其余接口缺失或无效凭据返回 `401`；跨应用访问其他应用的 `keyID` 返回 `404`；不同应用可使用相同的 `keyID` 或 `sessionId`。
- 数据库中的密钥、预签名与刷新记录均按 `application_id` 隔离；旧数据升级时自动归入 `default` 应用。
- `rsaDecryption` 默认关闭，仅在启用 `restTLS` 且对应 Key 显式设置 `"rsaDecryption": true` 时允许创建/使用 RSA 解密密钥。

#### 2. REST HTTPS（`restTLS`）与 MPC mTLS（`mpcTLS`）

- 启用 `restTLS` 后，整个 REST 端口（含 `/healthz`）切换为 HTTPS（最低 TLS 1.2）。RSA 解密、RSA 导入/导出及推荐的 RSA-PSS 签名均要求 HTTPS。详见 [Docker 部署文档](docs/deployment.md#为-rest-启用-https)。
- 节点间通信默认通过 `mpcTLS` 使用 TLS 1.3 双向认证，详见 [MPC mTLS 使用说明](docs/mtls/README.md)。

#### 3. 节点主密钥（MK）与静态分片加密

设置 `"encryptorMasterPasswordEnv"` 并通过环境变量注入密码后：
- **MK 保护**：首次启动生成 32 字节随机 MK，使用 PBKDF2-HMAC-SHA256（600,000 次迭代、随机 16 字节盐）从密码派生 KEK，并以 AES-256-GCM 加密写入 `node_master_key` 表。后续启动若密码缺失、错误或记录损坏，节点将在 `master_key` 阶段报错退出。
- **长期私钥分片加密**：通过 HKDF-SHA256 按节点、用途、`application_id`、算法和 `key_id` 派生独立 CEK，使用 AES-256-GCM 加密落库（`share_format = 1`；预留与已删除状态以 `share IS NULL` 表示）。旧版明文记录会在启用 MK 首次启动时自动迁移加密（SQLite）。
- **预签名加密存储**：`ecdsa_presignatures` 与 `frost_presignatures` 使用独立用途 `presign:<presignatureID>` 派生 CEK（同样绑定节点、`applicationID`、算法与 `keyID`），在读取明文与 `DELETE` 提交同一事务中完成认证解密；密文篡改、跨记录替换或未加载对应 MK 时拒绝消费。**注意**：静态加密不能防止数据库快照回滚引起的预签名复用，恢复数据库备份前仍须先清空可用预签名。

### 运行时机制（会话回收 / 重试 / 脱敏日志）

- **会话缓存与并发限流**：
  - 已完成或失败的 MPC 会话结果最多缓存 **5 分钟**（上限：每节点 **1,024** 个、每应用 **256** 个，满时淘汰最早完成的结果，完成后立即释放消息队列）。
  - 正在计算的会话不受清理影响；并发计算上限为每节点 **64** 个、每应用 **16** 个，超限返回 `503`。
  - 缓存过期、被淘汰或节点重启后，重放旧签名 `MPC-SessionID` 会返回 `409`（`session_reservations` 表仅记录已用会话防重放，不保存签名内容）。建钥、预签名与刷新依靠各自数据库表防止重放。启动时会清理超过 7 天的遗留临时文件。
- **节点间投递退避重试**：对连接故障、`404`（对端尚未建立本地会话）和 `503`（暂时繁忙）按 `100ms → 200ms → 400ms → 800ms → 1.6s → 2s`（含 ±20% 随机抖动）退避重试，单条消息含首发最多投递 **20 次**、总预算 **30 秒**；证书验证失败及其他 HTTP 状态码立即失败。该重试仅针对单条消息投递，不会重启失败的 MPC 会话。
- **脱敏结构化日志**：节点向 `stderr` 输出 JSON 日志，记录 `node_id`、操作、算法、状态、结果、耗时及 MPC 失败阶段；**绝不记录** `keyID`、`sessionId`、请求体、认证头、消息、摘要、签名、分片内容或底层错误原文。

---

## REST API 参考

### 通用约定（版本、协议发现与 MPC 会话头）

#### 版本与协议发现

| 接口 | 说明 |
| --- | --- |
| `GET /healthz` | 匿名健康检查，返回 `{"status":"ok"}`。 |
| `GET /version` | 返回服务主版本：`{"version":"1"}`。 |
| `GET /info/protocols` | 返回节点已启用协议，例如 `{"ecdsa":{"name":"cmp","curve":"secp256k1","version":1},"frost":{"name":"frost","curve":"ed25519","version":1}}`；配置齐全时包含 `"rsa":{"name":"circl-tss-rsa","version":1}`。 |

#### MPC 多节点会话请求头

所有需要节点间协同的接口（建钥、在线签名、预签名生成、刷新、复制、导出/导入、生成恢复数据、RSA-PSS、创建钱包）都需向参与节点**并发**发送完全相同的参数、查询参数及以下 HTTP 头：

- `MPC-SessionID`：每次操作生成全局唯一的新会话 ID（1~128 位 `[A-Za-z0-9_-]`，旧版 `/v1/keygen` 限制为 1~64 位小写 `[a-z0-9][a-z0-9_-]{0,63}`）。
- `MPC-RoutingID` 与 URL 查询参数 `?mpc_routing_id=<routingID>`：对 `MPC-SessionID` 原始字节计算 64 位 FNV-1a，清除最高符号位（`& 0x7fffffffffffffff`），格式化为 16 位小写十六进制字符串。
- `MPC-Players`：每个参与方一条请求头（如 `MPC-Players: 1`、`MPC-Players: 2`、`MPC-Players: 3`，或逗号分隔形式），顺序不限。除新版 `POST /rsa/keys/{keyID}/signpss` 按协议要求传 0 基索引外，其余服务端接口均传节点配置中的 `partyId`。

### 接口速查表

<details>
<summary>点击展开完整 REST 接口清单（按协议/模块分组）</summary>

| 模块 | 方法与路径 | 说明 | 会话头 |
| --- | --- | --- | :---: |
| 基础 | `GET /healthz` | 健康检查（匿名） | 否 |
| 基础 | `GET /version` | 查询主版本 | 否 |
| 基础 | `GET /info/protocols` | 查询已启用协议 | 否 |
| 旧版 | `POST /v1/keygen`、`GET /v1/sessions/{sessionId}` | 兼容旧版异步建钥与状态轮询 | 否 |
| ECDSA | `POST /ecdsa/keys` | 创建 secp256k1 门限密钥 | 是 |
| ECDSA | `POST /ecdsa/keys/{keyID}/publickey` | 查询根公钥或 BIP32 派生公钥 | 否 |
| ECDSA | `POST /ecdsa/keys/{keyID}/sign` | 在线门限签名（支持 `partial`） | 是 |
| ECDSA | `POST /ecdsa/keys/{keyID}/{count}/presiggen` | 批量生成预签名（1~8 份） | 是 |
| ECDSA | `POST /ecdsa/keys/{keyID}/signwithpresig` | 单机消费预签名返回部分签名 | 否 |
| ECDSA | `POST /ecdsa/keys/{keyID}/reshare` | 刷新全部持有者分片 | 是 |
| ECDSA | `POST /ecdsa/keys/{sourceKeyID}/keycopy` | 复制/扩缩容到新分片组 | 是 |
| ECDSA | `POST /ecdsa/keys/{keyID}/exportkey` | 协同导出重新分享密钥包 | 是 |
| ECDSA | `POST /ecdsa/keys/importkey` | 协同导入密钥包为新根密钥 | 是 |
| ECDSA | `POST /ecdsa/keys/{keyID}/exportkeyshare` | 单节点导出加密分片备份 | 否 |
| ECDSA | `POST /ecdsa/keys/importkeyshare` | 单节点恢复原分片备份 | 否 |
| ECDSA | `POST /ecdsa/keys/{keyID}/recoverydata` | 生成带证明的紧急恢复数据 | 是 |
| FROST | `POST /frost/keys` 及上述对应子路径 | Ed25519（接口形态与 ECDSA 对称） | 同上 |
| RSA | `POST /rsa/keys` | 创建 RSA 签名或解密密钥 | 是 |
| RSA | `GET` / `POST /rsa/keys/{keyID}/publickey` | 查询 SPKI DER 公钥（`POST` 含门限人数） | 否 |
| RSA | `POST /rsa/keys/{keyID}/sign` | 单节点 PKCS#1 v1.5 SHA-256 部分签名 | 否 |
| RSA | `POST /rsa/keys/{keyID}/signpss` | 多节点协同 RSA-PSS SHA-256 部分签名 | 是 |
| RSA | `POST /rsa/keys/{keyID}/decrypt` | 单节点 RSA-OAEP SHA-256 部分解密 | 否 |
| RSA | `POST /rsa/keys/importkey` | 协同导入外部或迁移的 RSA 签名分片 | 是 |
| RSA | `POST /rsa/keys/{keyID}/exportkey` | 全组协同加密导出 RSA 签名分片 | 是 |
| 通用 | `POST /key/{keyID}/count/presigs` | 查询当前节点可用预签名数量 | 否 |
| 通用 | `DELETE /key/{keyID}/presigs` | 清空当前节点该密钥全部预签名 | 否 |
| 通用 | `DELETE /key/{keyID}` | 删除当前节点该 `keyID` 分片（ECDSA/FROST/RSA）及预签名 | 否 |
| 钱包 | `POST /wallets` | 创建三节点助记词双根密钥钱包 | 是 |
| 钱包 | `GET /wallets/{walletID}/backup` | 读取当前节点的加密助记词备份 | 否 |

</details>

### ECDSA（CMP / secp256k1）

- **建钥**：`POST /ecdsa/keys?mpc_routing_id=<routingID>`
  - 请求体：`{"threshold":1,"curve":"secp256k1","keyID":""}`（`threshold` 为容错阈值，签名至少需要 `threshold + 1` 个节点；`keyID` 传空时由会话 ID 确定性生成；所有节点返回 `{"keyID":"..."}`）。
- **公钥查询**：`POST /ecdsa/keys/{keyID}/publickey`（无需会话头，单节点即可）
  - 请求体：`{"chainPath":null}` 查根公钥，或 `{"chainPath":[0,1]}` 查非硬化 BIP32 派生公钥。响应的 `curve` 为 `secp256k1`，`publicKey` 为 Base64 编码的 65 字节未压缩 SEC1 点。
- **在线签名**：`POST /ecdsa/keys/{keyID}/sign?mpc_routing_id=<routingID>`
  - 请求体：`{"chainPath":null,"messageHash":"<Base64 32字节摘要>"}`。
  - 默认返回完整 DER 签名 `{"signature":"..."}`；若所有参与节点请求体都加上 `"signatureFormat":"partial"`，节点返回结构化部分签名（含 `sShare`、`r`、`publicKey`、`playerIndex`、`threshold`、`sharing`），由客户端 SDK（`ECDSAFinalizeSignature`）合成。
- **预签名与消费**：
  - 生成：`POST /ecdsa/keys/{keyID}/{count}/presiggen?mpc_routing_id=<routingID>`（空请求体，`count` 为 `1`~`8`，返回有序 `{"ids":["..."]}`；已完成的同参数会话重启后仍返回原批次 ID）。
  - 消费：`POST /ecdsa/keys/{keyID}/signwithpresig`（无需会话头，向预计算组各节点发送相同 `presignatureId`、`chainPath` 与 32 字节 `messageHash`；空 `presignatureId` 仅应在首个节点使用以自动选取最早可用记录；节点提交删除事务后才返回 `additive` 部分签名，未知或已消费返回 `404`）。

### FROST-Ed25519

- **建钥**：`POST /frost/keys?mpc_routing_id=<routingID>`，请求体 `{"threshold":1,"curve":"ed25519","keyID":""}`，落库本地分片与 FROST 公共信息后返回 `{"keyID":"..."}`。
- **公钥查询**：`POST /frost/keys/{keyID}/publickey`，`chainPath` 传 `null`/`[]` 查根公钥，或传非硬化索引数组（范围 `0`~`2147483647`，硬化索引返回 `400`）。返回 `curve: "ed25519"` 与 Base64 编码的 32 字节公钥。普通 FROST 建钥记录使用根公钥确定初始 chain code。
- **在线签名**：`POST /frost/keys/{keyID}/sign?mpc_routing_id=<routingID>`，请求体 `{"chainPath":[0,1],"message":"<Base64 原始消息>"}`。默认返回完整 64 字节签名 `{"signature":"..."}`；全组传 `"signatureFormat":"partial"` 时返回部分签名供 `SchnorrFinalizeSignature` 合成。
- **预签名与消费**：
  - 生成：`POST /frost/keys/{keyID}/{count}/presiggen?mpc_routing_id=<routingID>`（`1`~`8` 份，存入 `frost_presignatures` 与 `frost_presign_batches`）。
  - 消费：`POST /frost/keys/{keyID}/signwithpresig`，请求体 `{"chainPath":[0,1],"message":"<Base64 原始消息>","presignatureId":"..."}`。返回兼容 Blockdaemon Go SDK v73.5.2 的 `additive` 份额（`presignatureId`、`schnorr_variant: "Ed25519"`、`curve: "ed25519"`、`playerIndex`、`threshold`、`r`、`publicKey`、`challenge`、`sShare`），在客户端模 Ed25519 群阶相加 `sShare` 并拼接在 `r` 后得 64 字节签名。

### RSA 门限建钥、签名与解密

#### 1. 建钥与用途隔离

`POST /rsa/keys?mpc_routing_id=<routingID>` 要求配置 `mpcTLS` 和主密码，且所有参与方均为可直连的服务端节点：

```json
{"bits": 2048, "threshold": 1, "keyID": "", "usage": "sign"}
```

- `bits` 支持 `2048`、`3072`、`4096`；生成安全素数耗时随位数增加，建钥会话上限 **15 分钟**。
- `usage` 支持 `"sign"`（省略时默认）与 `"decrypt"`。用途会写入分片记录，**签名与解密使用彼此独立的密钥**；创建或使用 `"decrypt"` 密钥必须直连节点 HTTPS（`restTLS`）并使用配置了 `rsaDecryption: true` 的 API Key。
- 选定节点中按 `partyId` 字符串排序的首台节点作为可信分发方，使用 CIRCL `tss/rsa` 生成完整私钥并通过 mTLS 分发分片。

#### 2. 查询公钥与门限签名

| 接口 | 请求体 | 响应与说明 |
| --- | --- | --- |
| `GET /rsa/keys/{keyID}/publickey` | 无 | `{"publicKey":"<Base64 SPKI DER>"}` |
| `POST /rsa/keys/{keyID}/publickey` | `{}` 或空 | 额外返回 `players`（总人数）与 `requiredSigners`（所需分片数） |
| `POST /rsa/keys/{keyID}/sign` | `{"messageHash":"<Base64 32字节 SHA-256 摘要>"}` | 单节点 PKCS#1 v1.5 部分签名（无需会话头，调用至少 `requiredSigners` 个节点后合并） |
| `POST /rsa/keys/{keyID}/signpss` | `{"hash":5,"messageHash":"<Base64 32字节摘要>","players":null}` | 协同 RSA-PSS 部分签名（`circl-rsa-pss-sha256-v1`）。`hash: 5` 格式要求节点静态 `partyId` 为 1 起数字 ID、会话头传 0 基 `MPC-Players`（如节点 `1,3` 传 `0,2`）；亦兼容旧版 `hash: "SHA256"` 与 1 起 ID |

#### 3. RSA-OAEP 门限解密

- 接口：`POST /rsa/keys/{keyID}/decrypt`（无需 MPC 会话头，必须 HTTPS + `rsaDecryption: true` API Key）。
- 使用可信途径获取的公钥按 OAEP-SHA256（MGF1-SHA256）加密，向至少 `requiredSigners` 个不同分片节点提交同一份 `{"ciphertext":"<Base64 密文>"}`。
- 返回 Base64 编码的 JSON 分片对象（`format: "circl-rsa-oaep-sha256-v1"`，含 `keyID`、`publicKey`、`players`、`threshold`、`ciphertext`、`share`），由客户端使用可信公钥和加密时的 OAEP `label` 校验并合并。
- **安全边界**：分片在 OAEP 校验前返回并可被代数变换，且解密器初始化存在可变耗时侧信道，只应向可信合并方授予 `rsaDecryption` 权限并通过认证 TLS 连接传输。

#### 4. 导入与跨集群迁移 RSA 签名密钥

- **导入外部 RSA 签名密钥**（`POST /rsa/keys/importkey?mpc_routing_id=<routingID>`）：
  - 要求配置 `mpcTLS`、加密存储、REST HTTPS、API Key 及 `keyTransfer.wrappingPrivateKeyFile`。
  - 仅支持由离线环境（如 `go-mpc-sdk` 的 `tsm.RSASecretShare` + `tsm.RSAWrapKeyShare`）按 `circl-rsa-sign-import-v1` 格式拆分的双安全素数 RSA 签名密钥（2048/3072/4096 位，`E = 65537`）。
  - 请求体：`{"keyID":"<可选>","wrappedKeyShare":"<Base64 加密分片封装>"}`。全组节点核对分片批次、公钥与门限并在落库前通过内部门限签名证明验证有效性。
- **导出并迁移 RSA 签名密钥**（`POST /rsa/keys/{keyID}/exportkey?mpc_routing_id=<routingID>`）：
  - **仅支持导出 `usage: "sign"`（或旧版签名）的 RSA 密钥**（解密密钥返回 `403`）；默认关闭，需配置 `keyTransfer.exportEnabled: true` 与 `exportWrappingKeys` 白名单，且满足 HTTPS、mTLS、加密存储与 API Key。
  - **必须由原密钥全部持有者参与同一导出会话**，请求体为 `{"wrappingKey":"<目标节点包装公钥 Base64 SPKI DER>"}`。各源节点绑定一致的 `splitID` 并输出可直接提交给目标集群 `POST /rsa/keys/importkey` 的 `wrappedKeyShare` 与 `publicKey`（不重建完整私钥，保留原公钥、原门限与 `partyId` 映射）。

### 密钥生命周期管理（刷新 / 复制 / 删除 / 预签名库存）

#### 1. 刷新密钥分片（`reshare`）

- 接口：`POST /ecdsa/keys/{keyID}/reshare` 与 `POST /frost/keys/{keyID}/reshare`（使用新建 MPC 会话头，请求体留空，向**所有**原分片持有者并发调用，成功返回 `204`）。
- 保留原 `keyID`、门限、根公钥与派生公钥；刷新期间同密钥的签名/预签名可能返回 `409`。
- 节点在 SQLite/MySQL 暂存候选分片并确认全组同一代次后才提交启用并清理旧预签名；协调端收到全部 `204` 后再恢复签名并重新备份分片。若仅部分节点返回 `204`，用**原会话**向全组重发；若在候选写入前中断且全组仍在旧代次，换新会话重试。

#### 2. 复制密钥到另一个分片组（`keycopy`）

- 接口：`POST /ecdsa/keys/{sourceKeyID}/keycopy` 与 `POST /frost/keys/{sourceKeyID}/keycopy`（使用新建 MPC 会话头与目标组 `MPC-Players`）。
- 目标阈值范围为 `1` 到 `目标组人数 - 1`，且目标组至少包含 `原阈值 + 1` 位原持有者。副本拥有独立分片和预签名，保留原根公钥与派生公钥，原密钥仍可通过原 `sourceKeyID` 使用。
- 示例（将原持有者 `1, 3`、阈值 `1` 的 `old-key` 复制到 `1, 2, 3` 且新阈值设为 `2`）：

| 算法 | 原持有者（节点 1、3） | 新加入节点（节点 2） |
| --- | --- | --- |
| ECDSA | 路径 `/ecdsa/keys/old-key/keycopy`<br>请求 `{"keyID":"new-key","threshold":2,"curve":""}` | 路径 `/ecdsa/keys/_/keycopy`<br>请求 `{"keyID":"new-key","threshold":2,"curve":"secp256k1"}` |
| Ed25519 | 路径 `/frost/keys/old-key/keycopy`<br>请求 `{"keyID":"new-key","threshold":2,"curve":"","schnorr_variant":""}` | 路径 `/frost/keys/_/keycopy`<br>请求 `{"keyID":"new-key","threshold":2,"curve":"ED-25519","schnorr_variant":"Ed25519"}` |

> 目标节点的 `peers` 须包含其他目标玩家；若调整了已有旧版 FROST 分片节点的 `peers`，请在配置中设置 `legacyFrostPlayers`（如 `["1","2","3"]`）。

#### 3. 预签名库存与本地删除

| 接口 | 作用 | 说明 |
| --- | --- | --- |
| `POST /key/{keyID}/count/presigs` | 查询可用预签名数 | 请求体 `{}`，返回 JSON 整数（未知密钥 `404`） |
| `DELETE /key/{keyID}/presigs` | 清空可用预签名 | 空请求体，成功 `204`，未知 `404`（需逐节点调用） |
| `DELETE /key/{keyID}` | 删除本地分片及预签名 | 空请求体，成功 `204`，未知 `404`，并发冲突 `409`。同应用下该 `keyID` 的 ECDSA / FROST / RSA 分片会一并清理，并保留已用 ID 防重放 |

### 密钥导出、备份与紧急恢复

#### 1. 跨集群密钥导出与导入（ECDSA / FROST）

| 方法与路径 | 作用与说明 |
| --- | --- |
| `POST /{ecdsa 或 frost}/keys/{keyID}/exportkey` | 请求 `{"chainPath":[],"wrappingKey":"<Base64 SPKI DER>"}`；`chainPath` 传空导出根密钥，非空导出派生子密钥；返回含 `version`、`wrappedKey`、`ciphertext` 的加密包（RSA-OAEP-SHA256 + AES-256-GCM） |
| `POST /{ecdsa 或 frost}/keys/importkey` | 请求 `{"keyID":"imported-key","threshold":2,"wrappedKeyShare":{...}}`；用新会话并发向保留原 `partyId` 的目标节点提交同次导出响应，解密重分享后作为新根密钥保存（保留 chain code） |

`keyTransfer` 配置说明（导出默认关闭，启用需重启节点）：

```json
{
  "keyTransfer": {
    "exportEnabled": true,
    "wrappingPrivateKeyFile": "../certs/key-transfer-dev-4096/rsa-private.pem",
    "exportWrappingKeys": ["<对应目标节点的 Base64 SPKI DER RSA 公钥>"]
  }
}
```

- 导出请求中的 `wrappingKey` 必须精确匹配 `exportWrappingKeys` 白名单（即使导给本节点自己也须显式列入），否则返回 `403`。
- 运行 `go run ./cmd/mpc-wrapkeygen` 可生成 4096 位测试 RSA 包装密钥对（输出至 `certs/key-transfer-dev-4096`，会保留已有文件不覆盖）。导出包使用本项目版本 1 格式，Blockdaemon SDK 包裹格式需另行适配。

#### 2. 单节点分片备份（仅 ECDSA / FROST）

- 接口：`POST /{ecdsa 或 frost}/keys/{keyID}/exportkeyshare` 与 `POST /{ecdsa 或 frost}/keys/importkeyshare`。
- **无需 MPC 会话头和对端在线**，仅处理长期私钥分片（不含预签名），共用 `keyTransfer` 的 RSA 包装私钥与白名单配置。
- 备份携带 `partyId`、`applicationID`、`keyID`、`sessionId`、阈值与创建时间；仅可在原 `partyId` 和原 `applicationID` 下恢复（缺失/已删除可恢复，相同分片幂等成功，分片或会话冲突及存在待提交 `reshare` 返回 `409`）。执行 `reshare` 后请重新备份。

#### 3. 紧急恢复完整私钥（ERS，仅 ECDSA / FROST）

- 接口：`POST /{ecdsa 或 frost}/keys/{keyID}/recoverydata`（需配置 `emergencyRecovery.enabled: true` 与可信 RSA 公钥白名单，与 `keyTransfer.exportEnabled` 独立）。
- 参与节点确认参数一致后各自返回 RSA 加密且带公开可验证证明的恢复数据（节点不拼出完整私钥）。收集 `threshold + 1` 份数据后，使用 `cmd/mpc-recovery`（`combine` / `validate` / `recover`）可在全节点离线时恢复根私钥与 chain code。详情参见 [紧急恢复说明](docs/emergency-recovery.md)。

#### 4. 三节点助记词钱包

- `POST /wallets` 与 `GET /wallets/{walletID}/backup` 用于一次创建并各自备份受同一套助记词保护的 ECDSA + Ed25519 双 3-of-3 根密钥。详情参见 [助记词钱包说明](docs/mnemonic-wallet.md)。

---

## 开发与测试

运行全部单元测试与本地集成测试：

```powershell
go test ./...
```

如需运行包含 **MySQL 8.4.13** 实库验证的测试：

```powershell
$env:MPC_TEST_MYSQL_DSN = "root:P@ss0wrd@tcp(127.0.0.1:3306)/"
go test ./internal/config ./internal/keystore ./internal/node
```
