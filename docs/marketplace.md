# GitHub Actions Marketplace 上架信息

本文件记录 LeakPulse Action 在 GitHub Actions Marketplace 的发布文案与检查项，
避免「仓库改了、Marketplace 页面还是旧描述」。

## 当前状态

- `action.yml` 已包含 `name`、`description`、`author`、`branding`（`shield` / `purple`）。
- `description` 长度 **97 字符**（Marketplace 上限 125）。
- 剩余一步需要人工完成：在 GitHub Release 页面勾选
  **“Publish this Action to the GitHub Marketplace”**，选择分类并确认协议。
  REST API 不支持代替维护者勾选；本仓库的自动化只做到「元数据与版本就绪」。

## Listing copy

| 字段 | 值 |
| --- | --- |
| Name | `LeakPulse Secret Scan` |
| Short description | `Zero-dependency secret scanner for git history and working trees. Fails CI when credentials leak.` |
| Category | `Security` |
| Secondary category | `Code quality`（可选，若 Marketplace 允许） |
| Pricing | Free (MIT) |
| Branding | `shield` / `purple` |
| Tags | `security`, `secrets`, `git`, `python`, `sarif` |

## 页面正文（可直接粘贴）

```markdown
# LeakPulse Secret Scan

Catch API keys, tokens, private keys and high-entropy strings before they leave
your repository — with zero dependencies and no network calls.

### Why

- **28 built-in rules**, including AWS, GitHub, OpenAI, DeepSeek, Aliyun,
  Tencent Cloud, Feishu/WeCom/DingTalk webhooks and Afdian tokens.
- **Worktree, staged changes and git history** in one scan.
- **Zero dependencies**: pure Python standard library, auditable, offline.
- **Outputs**: text, JSON, SARIF 2.1.0 (GitHub Code Scanning) and a single-file
  HTML audit report.
- **Baseline mode**: adopt the Action in an existing repository without turning
  every legacy finding into a permanently red job — only *new* secrets fail.

### Usage

```yaml
permissions:
  contents: read
  security-events: write   # only when format: sarif

steps:
  - uses: actions/checkout@v4
    with:
      fetch-depth: 0
  - uses: stackpulse-lab/leakpulse@v0.5.1
    with:
      history: "100"
      fail-on: high
```

All findings are masked in logs. LeakPulse never uploads code or secrets; the
only optional network step is the separate `upload-sarif` action.

MIT licensed. Docs and reproducible examples:
<https://github.com/stackpulse-lab/leakpulse>
```

## 发布前检查清单

1. `python3 run_tests.py` 全通过。
2. `leakpulse scan . --history 0 --fail-on high` 为 0 findings。
3. `action.yml` 的 `description` ≤ 125 字符，`branding.icon` / `color` 在
   [GitHub 允许列表](https://docs.github.com/actions/creating-actions/metadata-syntax-for-github-actions#branding)
   内（`shield`、`purple`）。
4. tag 与 `leakpulse.__version__` 一致，Release 同时上传 wheel 与 sdist。
5. 人工在 Release 页勾选 Marketplace 发布；勾选前不要对外宣称「已上架」。
