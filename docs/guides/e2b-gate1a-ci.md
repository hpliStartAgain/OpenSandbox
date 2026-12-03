---
title: E2B Gate 1a 手工 CI
description: 使用固定 Python 和离线 wheelhouse，在专用受信 runner 上调用 E10 验收器。
---

# E2B Gate 1a 手工 CI

此 workflow 是 OSEP-0027 E10b 的独立候选，仅通过 `workflow_dispatch` 运行。它调用 E10a 验收器，不部署集群、不注册 runner，也不修改既有 E8 CI。GitHub job 和真实后端验收当前均为 `NOT_RUN`；本地 fixture 与目标平台离线安装不证明 Gate 1a 通过。本页面向实验操作人员，候选阶段不加入公共指南侧栏；从 workflow 源文件进入。

## 前置条件

- 先叠加冻结的 E10a-v2，确保 `integration-env.sh verify-e2b-compat --spec PATH --output PATH`、`verify/e2b-compat.sh` 和 `verify/e2b-compat.py` 可用。接口使用 `E2B_COMPAT_VERIFY=1`、`E10_PYTHON`、`E10_NATIVE_API_KEY`、`E10_EXPECTED_CACHE_STATE`。run spec 中的 `timeout_max_seconds` 是 shim 配置的最大租期，取 300 至 86399 秒。`native_timeout_receipt` 指向原生部署的挂载配置观测记录，允许其最大租期未设置。若原生部署设置了上限，shim 的上限须小于或等于它。结果 schema 为 `osep0027-e10a-v2`。
- 使用独占、受信的 Linux x86_64 runner，标签为 `self-hosted, Linux, X64, osep0027-kvm`。固定 checkout action 使用 Node.js 24，要求 runner 版本至少为 2.327.1。该 runner 不运行公开 PR 或不可信分支。runner 服务账户、解释器、系统库、Docker/Kubernetes 工具和宿主环境由运维方预先审查；hash-lock 不构成宿主隔离。
- 预先配置 `e2b-gate1a-trusted` environment，仅允许已审阅的 dispatch 分支，并配置实际审批人与密钥访问规则。workflow 引用 environment 不会自动配置这些保护。仅从已审阅的 commit 手工 dispatch；label 也不能替代 runner 访问控制。
- 在 runner 预置 CPython **3.12.3** 与标准库 `venv`、`ensurepip`，不能使用已有 venv。workflow 不下载解释器。预置解释器和随附 pip 属于受信宿主基线，pip 不从 PyPI 升级。实际 SDK 安装仅使用下述固定 wheel。
- 现有隔离实验环境、run spec、shim、证书和冷/热 receipt 由操作人员预先准备。CI 不负责准备或改变缓存状态。
- runner 不得全局持有控制密钥，也不得遗留 `PYTHON*`、`PIP_*`、`UV_*`、`DYLD_*`、`VIRTUAL_ENV`、`CONDA_PREFIX`、`LD_PRELOAD`、`LD_LIBRARY_PATH` 环境变量。准备器拒绝这些变量，即使值为空。runner 的 shell 启动环境也必须受信。

## 配置与运行

在受保护 environment 配置以下变量。路径必须指向 runner 本机的绝对路径，不能使用本地操作端的路径。

| 名称 | 内容 |
|---|---|
| `E2B_GATE1A_PYTHON3_12_3` | 受信 CPython 3.12.3 可执行文件路径 |
| `E2B_GATE1A_PYTHON_SHA256` | 独立核验的解释器二进制 SHA-256，按解析符号链接后的实际文件计算 |
| `E2B_GATE1A_WHEELHOUSE` | 独立、只读的 wheelhouse 目录 |
| `E2B_GATE1A_COLD_SPEC` | 操作人员准备的 cold run spec 路径 |
| `E2B_GATE1A_COLD_SPEC_SHA256` | 预审 cold run spec 的 SHA-256 |
| `E2B_GATE1A_HOT_SPEC` | 操作人员准备的 hot run spec 路径 |
| `E2B_GATE1A_HOT_SPEC_SHA256` | 预审 hot run spec 的 SHA-256 |

将 native key 配置为 environment secret `E2B_GATE1A_NATIVE_API_KEY`。密钥只注入执行验收的 step，安装与摘要生成 step 不声明此 secret。准备器在密钥注入前核对 Python patch、解释器二进制哈希、spec 哈希、最大租期、shim 哈希及缓存、版本和原生租期三份收据是否为实际文件。解释器的标准库、随附 pip 和动态库仍属于预审宿主基线；单个可执行文件哈希不覆盖这些文件。不得将密钥写入 run spec、仓库、wheelhouse、命令参数或 artifact。

wheelhouse 必须与 `.github/scripts/e2b-gate1a-wheels.json` 的 28 个文件完全一致。它包含 Linux CPython 3.12 使用的完整 SDK 传递依赖；额外保留输入快照中的 `exceptiongroup` 兼容 wheel，版本及哈希同样固定。不得加入 README、sdist、其他版本、符号链接或下载缓存。准备器先复制到私有临时目录并逐个校验 SHA-256，再使用 `--no-index --require-hashes --only-binary=:all: --no-cache-dir` 安装。requirements 和 manifest 不一致、缺 wheel、未知文件或哈希错误均立即失败。SDK wheel 的固定 SHA-256 为 `67f43430ae8ba323e3196a46a53a332dec08172ecd2c12d6dd4b64700dfc77df`。

从 Actions 页面选择已审阅的分支和 `cold` 或 `hot`。每次执行创建新的 venv 与私有证据目录，不复用已有安装。`E10_PYTHON` 指向带 `-I` 的启动器，避免当前目录、用户 site 和 `PYTHONPATH` 改变 SDK 导入。验收器返回非零时 job 失败；存在 `NOT_RUN` 时不能据此宣称 Gate 1a 通过。

## 证据与清理

artifact 仅包含字段白名单投影 `summary.json`：冻结 E10a-v2 的 90 个 T1–T5 叶项、5 个工具项及其完整状态、有限非负耗时、重新计算的计数与 coverage、受限进程模式、完整 `results.json` 和原始收据的 SHA-256。它不复制 reason、资源 ID、URL、headers、签名地址、操作人员自由文本、原始结果或日志。投影拒绝缺失/新增 case、不同 schema、变化的分母、未知状态、非有限耗时或与分项矛盾的总状态。不会因为内容是 JSON 或不含某个密钥字符串，就允许原文上传。

此边界与 E10a 的完整证据要求共同生效：「完整」指保留全部结构化分母和状态。专属原文与来源收据留在 operator 受控存储；artifact 明确记录 `private_sources_published=false`、`independent_source_readback=NOT_RUN`。原文未公开、未独立回读，不能仅凭投影授予 Gate 1a 通过。

完整结果与日志留在 runner 的 `$RUNNER_TEMP/e2b-gate1a-private-RUN_ID-RUN_ATTEMPT/`，权限受 `umask 077` 约束；原始日志不写入 Actions 控制台。操作人员必须在受控入口核对 E10a 分母、receipt、版本和冷/热证据，再按实验环境的保留规则删除本次私有目录及 `e2b-gate1a-venv-*`。摘要本身不证明真实后端、隔离安全或冷/热事实，也不代替 E10a 的 sandbox cleanup。

若 runner 被强制终止，先按本次 run ID 核对 listener、shim 子进程和带归属标签的剩余实例，再处理本次 venv。受保护目录中的原始记录按保留策略回读和清理。GitHub 强制取消后的自动回收仍待实测。

checkout 与 artifact action 固定为官方仓库中的不可变 commit，分别为 [checkout d23441a](https://github.com/actions/checkout/commit/d23441a48e516b6c34aea4fa41551a30e30af803) 和 [upload-artifact ea165f8](https://github.com/actions/upload-artifact/commit/ea165f8d65b6e75b540449e92b4886f43607fa02)。更新 action、Python 或任一 wheel 时，需要重新冻结版本、哈希并复核候选。

## 本地检查

```bash
python3 -m unittest discover -s .github/scripts/tests -p 'test_e2b_gate1a_ci.py' -v
actionlint -config-file .github/scripts/e2b-gate1a-actionlint.yaml .github/workflows/e2b-shim-gate1a.yml
```

这些 fixture 不读取凭据、不连接实验环境。Linux x86_64 CPython 3.12.3 上可在无控制密钥的独立临时目录执行准备器，验证实际安装与 SDK 导入；不得把跨平台 `pip --target` 安装记作 Linux 原生导入通过。
