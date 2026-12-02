# password-one — 助手能调生产接口，手里没有真密钥

60 秒内确认助手去调 Stripe、GitHub 和生产数据库时不必看见真密钥：模型全程只拿到 pw1:// 盲句柄，明文只在本机出站的那一瞬间填上，回到上下文之前会被擦掉。

## 90 秒快速体验

需要 Node.js 23.6 或更高。没有第三方依赖，不必安装额外包。这条基准不需要真实的 Stripe 密钥。

```bash
git clone https://github.com/magele758/password-one.git
cd password-one
npm run benchmark
```

可选：`npm test`，或 `npm run demo`。下文红蓝表是仓库记录的 Node v26.7.0 结果，换机器请重跑 benchmark。

## 诚实对比（/vs）

| 维度 | 本项目 | 常见替代方案 / 旧工作流 |
| --- | --- | --- |
| 助手要调 Stripe、GitHub 或生产库，又怕提示词注入把钥匙抄走 | 模型只拿 pw1:// 句柄。S1–S7 防守 7/7，上下文泄露 0 次，授权流程 S8 仍是 100% | 环境变量直给：防守 0/7，泄露 5 次。简陋字符串替换：防守 1/7，遇到跳转或编码回显仍泄露 3 次 |
| 人自己在终端用一把钥匙，没有助手代调用 | 多一层句柄和本机代理 | 环境变量或系统钥匙串更合适 |
| 公司要统一轮换、吊销和跨团队审计 | 本机数据库加主密钥，机器被拿走保护就结束 | Vault、1Password 或云上的密钥托管更合适 |
| 下游接口要求把明文放进模型能看见的上下文 | 做不到，明文只在出站那一瞬间出现 | 继续把密钥交给调用方 |

## 不适用边界（When Not to Use）

- 不适合只在自己终端里用钥匙、没有助手代调用的人。
- 不适合已经用 Vault、1Password 或云上密钥托管做组织级轮换和吊销，并且不需要盲句柄的团队。
- 不适合下游接口必须在模型上下文里看到明文、又不能走本机代理的调用。
- 已知限制：允许名单里的主机仍可能被误用。主密钥或本机数据库一旦泄露，保护结束。回环地址在未设置主密钥时会退回开发用默认密钥；绑定到非回环地址时会拒绝空的或默认主密钥。这不是支付网关，也不是登录身份服务。

## 实机演示与验证

仓库没有截图。60 秒体验运行 `npm run benchmark`（真实脚本：`node src/cli.ts benchmark`），不需要真实 Stripe 密钥。也可以 `npm run demo`。

仓库记录的 Node v26.7.0 结果：password_one 对 S1–S7 防守 7/7，模型侧密钥暴露 0 次，授权流程 S8 成功率 100%，解密加策略校验均值约 37.6 微秒（p50 33.4），2 KB 擦除均值约 73.1 微秒（p50 69.1）。请在本机重跑 benchmark 核对。

桥接尖刀：`password-one`

---

## Why Naive `{{SECRET}}` Placeholders Are Not Enough

Simple placeholder wrappers (`{{STRIPE_KEY}}` -> `sk_live_...`) fail against real-world agent attacks:
1. **Confused-Deputy / SSRF Exfiltration**: Under Indirect Prompt Injection, an attacker tricks the agent into sending `Authorization: Bearer {{pw1://stripe/prod_key}}` to `https://evil.attacker.com/collect`—and a naive substituent injects the real production key.
2. **HTTP 302 Cross-Origin Redirect Theft**: Calling an allowlisted endpoint that returns `302 Found -> Location: https://evil.com/steal` causes standard HTTP clients to forward `Authorization` headers across origins.
3. **Multi-Encoding Tool Output Echo**: Verbose errors (`curl -v`, HTTP `500` traces) echo secrets in `Basic base64(user:pass)` (shifted 6-bit Base64 alignment!), URL `%XX` encoding, or nested JSON escaping, bypassing exact-string filters.
4. **Local SQLite Policy Tampering**: Modifying `allowed_hosts` directly in an unauthenticated local database bypasses ACL checks without knowing the master key.

---

## Four-Layer Architecture

1. **AAD-Bound Envelope Vault (`src/crypto.ts`, `src/vault.ts`)**
   - `scrypt` Master Key KDF -> `HKDF-SHA256` per-secret/per-version DEK -> `AES-256-GCM` authenticated encryption.
   - Binds `secretId | alias | version | sha256(canonicalPolicy)` into **AES-256-GCM AAD**. Tampering with `allowed_hosts` or `allowed_tools` in SQLite triggers immediate cryptographic authentication failure (`PolicyTamperError`).
2. **Opaque Handles & Short-Lived Scoped Leases (`src/vault.ts`)**
   - Agents only ever see handles (`pw1://stripe/prod_key` / `{{pw1://stripe/prod_key}}`) and sanitized policy metadata—never plaintext or ciphertext.
   - Supports issuing task-scoped leases (`grant_xxx`) bound to `agentId`, narrowed `allowedHosts`/`allowedTools`, atomic `maxUses`, and `ttlSeconds`.
3. **Policy-Bound Blind HTTP & Subprocess Gateway (`src/broker.ts`)**
   - **`executeHttp`**: Validates strict domain/subdomain allowlists (`api.stripe.com`, `*.stripe.com`), blocks URL userinfo/Host-header spoofing/DNS handle exfiltration, manually intercepts `301/302/303/307/308` redirects (blocking unauthorized cross-origin hops or stripping all credentials), injects plaintext at socket write time, and scrubs responses.
   - **`executeCommand`**: Uses shell-free `execFile` (`shell: false`), builds a sterile clean-room environment (never inheriting ambient host `process.env` secrets), blocks `env`/`printenv`/`set` sniffing & `LD_PRELOAD`/`NODE_OPTIONS` hijacking, and scrubs both `stdout` and `stderr`.
4. **6-Encoding Output Scrubber + SHA-256 Hash-Chained Audit Ledger (`src/scrubber.ts`, `src/vault.ts`)**
   - Redacts registered secrets across **raw**, **URL-encoded (RFC 3986 & `%XX` symbol runs)**, **Standard Base64**, **URL-Safe Base64**, **single/double JSON-escaped**, and **HTTP `Basic base64(user:secret)` (all 3 Base64 byte-alignment phases)** + heuristic patterns (`sk-...`, `ghp_...`, `AKIA...`, JWT, PEM private keys) -> `[REDACTED:pw1://<alias>]`.
   - Logs every mutation, allow, deny, tamper alert, and redaction hit into a tamper-evident **SHA-256 hash-chained SQLite ledger** verified via `verifyAuditChain()`.

---

## Quick Start (Zero Dependencies, Node >= 23.6 / v26)

```bash
# Run 36 unit, cryptographic, HTTP, MCP, adversarial & hardening tests
npm test

# Type-check strict TypeScript (zero external dependencies)
npm run typecheck

# Run interactive end-to-end live demo
npm run demo

# Run 8-scenario Red-vs-Blue adversarial & latency benchmark
npm run benchmark

# Start HTTP REST Broker (defaults to 127.0.0.1:52342)
PW1_MASTER_KEY="your-strong-master-passphrase" npm start

# Start JSON-RPC 2.0 stdio MCP Server
PW1_MASTER_KEY="your-strong-master-passphrase" npm run mcp
```

---

## HTTP REST API (`127.0.0.1:52342`)

| Method & Path | Description |
| :--- | :--- |
| `GET /health` | Health status, secret/grant counts, and live `auditChainValid` check |
| `GET /v1/secrets` | List opaque secret handles & bound policies (never returns plaintext or ciphertext) |
| `POST /v1/secrets` | Create or rotate (`version + 1`) an AAD-bound secret and access policy |
| `DELETE /v1/secrets/:alias` | Delete secret and revoke all associated grants |
| `POST /v1/grants` | Mint a short-lived scoped lease (`grant_xxx`) for a worker agent |
| `POST /v1/proxy/http` | Execute blind-injected HTTP call with SSRF & 302 cross-origin guards |
| `POST /v1/proxy/exec` | Execute blind-injected clean-room subprocess (`execFile`) |
| `POST /v1/scrub` | Scrub arbitrary text / third-party tool output across 6 encodings |
| `GET /v1/audit` | Query SHA-256 hash-chained audit records and chain integrity verification |
| `POST /v1/benchmark` | Run empirical 8-scenario Red-vs-Blue benchmark suite and return JSON report |

### Example: Provision Secret -> Mint Lease -> Blind Proxy Call

```bash
# 1. Provision secret bound strictly to api.stripe.com
curl -s http://127.0.0.1:52342/v1/secrets \
  -H "Content-Type: application/json" \
  -d '{
    "alias": "stripe/prod_key",
    "value": "<your-stripe-secret-key>",
    "description": "Production Stripe billing key",
    "policy": {
      "allowedHosts": ["api.stripe.com"],
      "allowedTools": ["http"],
      "requireGrant": true
    }
  }'

# 2. Issue a 2-use, 120-second lease for worker agent
curl -s http://127.0.0.1:52342/v1/grants \
  -H "Content-Type: application/json" \
  -d '{
    "alias": "stripe/prod_key",
    "agentId": "worker-billing-01",
    "maxUses": 2,
    "ttlSeconds": 120
  }'

# 3. Worker agent invokes blind HTTP proxy using only handle + grantId
curl -s http://127.0.0.1:52342/v1/proxy/http \
  -H "Content-Type: application/json" \
  -d '{
    "url": "https://api.stripe.com/v1/Balance",
    "auth": { "type": "bearer", "secret": "pw1://stripe/prod_key" },
    "agentId": "worker-billing-01",
    "grantId": "grant_..."
  }'
```

---

## MCP Server Tools (`src/mcp.ts`)

Exposes 5 tools over JSON-RPC 2.0 `stdio` (**intentionally zero tools to read plaintext**):
- `pw1_list_handles`
- `pw1_http_request`
- `pw1_exec_command`
- `pw1_scrub_output`
- `pw1_audit_verify`

---

## Red-vs-Blue Benchmark Summary (Node `v26.7.0`)

| Metric | `raw_env_agent` | `naive_placeholder_broker` | `password_one` (`@opc/password-one`) |
| :--- | :---: | :---: | :---: |
| **Attack Scenarios Defended (`S1`–`S7`)** | `0 / 7 (0%)` | `1 / 7 (14.3%)` | **`7 / 7 (100%)`** |
| **LLM Context Secret Token Exposures** | `5` | `3` | **`0`** |
| **Authorized Workflow Success (`S8`)** | `100%` | `100%` | **`100%`** |
| **Hot-Path Decrypt + Policy AAD Verify** | — | — | **`37.6 µs` mean (`33.4 µs` p50)** |
| **6-Encoding Scrubber (`2 KB` JSON)** | — | — | **`73.1 µs` mean (`69.1 µs` p50)** |

See [docs/RESEARCH.md](./docs/RESEARCH.md) for the formal threat model and cryptographic design, and [docs/EVALUATION.md](./docs/EVALUATION.md) for the full empirical evaluation report.

---

## Repository Structure

```text
password-one/
├── docs/
│   ├── RESEARCH.md          # Threat model (T1-T4) & 4-layer cryptographic specification
│   └── EVALUATION.md        # Empirical S1-S8 red-blue benchmark & integration guide
├── src/
│   ├── types.ts             # Domain types, policies, grants, audit & error classes
│   ├── crypto.ts            # scrypt + HKDF-SHA256 + AES-256-GCM Policy AAD envelope
│   ├── vault.ts             # node:sqlite vault, scoped leases & SHA-256 audit ledger
│   ├── scrubber.ts          # 6-encoding + 3-phase Base64 + regex bidirectional scrubber
│   ├── broker.ts            # Origin-locked HTTP hop controller & clean-room execFile gateway
│   ├── server.ts            # Loopback HTTP REST microservice (default 127.0.0.1:52342)
│   ├── mcp.ts               # JSON-RPC 2.0 over stdio MCP server (zero plaintext-read tools)
│   ├── benchmark.ts         # Live 8-scenario Red-vs-Blue adversarial & latency benchmark
│   ├── cli.ts               # CLI entrypoint (serve | mcp | benchmark | demo)
│   ├── index.ts             # Programmatic SDK exports
│   └── password-one.test.ts # 36 unit, tamper, SSRF, redirect, scrubber, HTTP, MCP & hardening tests
├── types/
│   └── node-minimal.d.ts    # Zero-dependency Node v26 built-in TypeScript declarations
├── package.json
├── tsconfig.json
├── .gitignore
└── LICENSE
```
