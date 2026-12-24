# scholar-proxy

跨平台本地代理，用 Python 标准库接入 CERNET `scholar.edu.cn` 国际学术资源通道。

在已开通该通道的校园网里，不必常驻 `scholartools`，也不改系统 DNS。本机只做分流和 TCP 隧道：白名单域名经通道 DoH 解析到 `205.164.0.0/16` 后，把连接转到通道侧反向代理；其余流量直连。

参考：

- [blankwy/dsh-scholar-access](https://github.com/blankwy/dsh-scholar-access)
- [Scholar 证书域名表](https://docs.google.com/spreadsheets/d/1ptvcRCTVsz6d5ZV1_QsDIkhCjHLvTjcZWTdwaPfDtHc/edit?usp=sharing)
- [linux.do 讨论](https://linux.do/t/topic/2119879)

## 工作方式

```
浏览器 / git / pip
        │
        ▼
scholar-proxy  (HTTP 127.0.0.1:18080  /  SOCKS5 127.0.0.1:18081)
        │
        ├─ DoH https://doh.scholar.work/dns-query
        │     白名单域名 → 205.164.0.0/16  → TCP 隧道到通道反向代理
        │
        └─ 未命中或 DoH 拒绝 → 系统 DNS 直连
```

本地**不签发证书、不做中间人**。HTTPS 客户端自己完成 TLS，SNI 仍是原始域名。通道反向代理会出示 `Scholar Service` 证书，链到 `Scholar Root CA v1`。这是通道本身的设计：经通道的 HTTPS 会在对端终止，运营方具备审计能力。

`auto` 模式只对内置域名表（证书 SAN 列表 + 常见学术/开发站点后缀）发起 DoH；DoH 若返回非通道地址，则按普通地址连接。`always` 模式对每个域名都问一次 DoH。

## 环境要求

- Python 3.9+
- Windows / macOS / Linux
- 无第三方依赖
- **仅在已开通该通道的校园网内有效**。通道地址对公网不可达，本工具也不尝试绕过学校或通道侧的准入控制。

## 快速开始

```bash
python -m scholar_proxy serve
```

或安装后：

```bash
pip install -e .
scholar-proxy serve
```

默认监听：

| 协议 | 地址 |
|---|---|
| HTTP / HTTPS CONNECT | `127.0.0.1:18080` |
| SOCKS5 | `127.0.0.1:18081` |

命令行工具可先导出环境变量：

```bash
# Linux / macOS
eval "$(python -m scholar_proxy env)"

# Windows PowerShell
python -m scholar_proxy env --shell powershell | Invoke-Expression
```

然后：

```bash
git ls-remote --heads https://github.com/git/git
python -c "import urllib.request; print(urllib.request.urlopen('https://github.com').status)"
```

浏览器用系统或浏览器代理，指向 `127.0.0.1:18080`（HTTP）或 `127.0.0.1:18081`（SOCKS5）。也可：

```bash
python -m scholar_proxy pac > scholar-proxy.pac
```

浏览器要信任通道证书时，把 `scholar-proxy ca` 打出的 **公开根证书** 导入该浏览器自己的信任库。本工具默认不写操作系统证书库。

## 常用命令

```bash
python -m scholar_proxy serve --verbose
python -m scholar_proxy serve --mode always
python -m scholar_proxy resolve github.com huggingface.co pypi.org
python -m scholar_proxy test
python -m scholar_proxy ca --write
python -m scholar_proxy env --shell bash
```

`test` 会依次做：DoH 解析、连到解析地址、读取对端证书链、核对内置 pin。全部失败时，通常是当前网络没有开通该通道。

## 证书

内置根证书是从通道真实握手链抓取的公开证书，指纹：

```
4D:A1:57:8B:88:9D:A6:F0:4C:BA:86:F9:0A:34:7E:8F:D1:56:9C:64:69:FE:2D:64:C0:EF:04:96:31:0B:06:0A
```

`env` 会在 `~/.scholar-proxy/` 写入：

- `scholar-root.pem`：仅通道根
- `ca-bundle.pem`：系统根 + 通道根

并导出 `SSL_CERT_FILE`、`REQUESTS_CA_BUNDLE`、`GIT_SSL_CAINFO`、`NODE_EXTRA_CA_CERTS` 等变量，让 `git` / `pip` / `curl` / Node 在走本地代理时能校验通道证书。

若 `test` 报告 pin mismatch，说明通道更换了证书，先停用再更新 `scholar_proxy/data/scholar-root-ca.pem`。

## 配置

| 参数 | 默认 | 说明 |
|---|---|---|
| `--doh` | `https://doh.scholar.work/dns-query` | 通道 DoH |
| `--mode` | `auto` | `auto` 只解析候选域名；`always` 全量 DoH |
| `--http` | `127.0.0.1:18080` | HTTP 代理监听 |
| `--socks` | `127.0.0.1:18081` | SOCKS5 监听 |
| `--extra-host` | 无 | 额外强制进入候选名单的域名 |
| `--no-http` / `--no-socks` | 关闭对应监听 | 至少保留一个 |

默认只绑定本机回环地址。

## 开发

```bash
python -m unittest discover -s tests -v
```

## 声明

本项目只做本地分流、DoH 选路和证书信任材料管理：不绕过身份认证，不修改通道策略，不内置账号或密钥。使用前请确认所在学校已开通该通道并允许此类用法。通道白名单由运营方维护，名单外域名仍直连。
