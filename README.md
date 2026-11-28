# macsec-key-rotation-validator

验证 MACsec 密钥轮换、AN 和链路状态。

> **声明：本项目中所有帧均为模拟帧。** 不执行任何真实的 MACsec 加密
> （无 AES-GCM、无真实 SAK 派生、不收发真实网络报文）。SAK、SCI、
> packet number 均为模拟标签，仅用于推演密钥轮换期间接收端的状态机行为。

## 背景

MACsec 密钥轮换时，新旧 SAK 会短暂并存：发送端 AN 已切换，但接收端可能
还在使用旧的 replay window 与旧 SA。这会导致部分加密流量被丢弃、另一些
帧命中错误的 key。本工具按时间线模拟这一过程，逐帧计算可用密钥与重放
状态，帮助定位轮换窗口中的丢帧与错误 key 问题。

## 环境

- Node.js >= 24.16.0（开发验证版本为 24.16.0）

## 使用

```bash
# 运行示例场景（完整逐帧报告）
node src/cli.js examples/rotation.json

# 只看汇总：丢弃帧、错误 key、切换顺序
node src/cli.js examples/rotation.json --summary

# 运行测试
node --test
```

## 输入（场景 JSON）

| 字段 | 说明 |
| --- | --- |
| `secureChannel.sci` | Secure Channel 的 SCI |
| `replayWindow` | 接收端 replay window 大小 |
| `keyChain[]` | 密钥链：`keyId`、`sak`（模拟标签）、`an`、`installedAt`、`deletedAt`（可选） |
| `events[]` | 链路事件与模拟帧，按 `tick` 归并排序 |

事件类型：

- `frame`：模拟帧，字段 `id`、`tick`、`an`、`pn`、`sakId`（发送端加密所用 key）、`sci`（可选）
- `link-migrate`：链路迁移，`toSci`；存活的 key 随链路重新绑定到新 SCI
- `install` / `delete`：显式装/删 key（`keyChain` 的 `installedAt`/`deletedAt` 会自动展开为这两类事件）

同一 `tick` 内事件按确定顺序处理：`install` < `link-migrate` < `frame` < `delete`。

## 输出（报告）

- `frames`：逐帧判定结果（`status`、`reason`、`keyId`、`wrongKey`、`windowJump`）
- `droppedFrames`：所有被丢弃的帧
- `wrongKeyFrames`：命中错误 key 的帧（AN 重用 / 对端不同步导致 SAK 不匹配）
- `switchOrder`：key 激活（安装）顺序，即 AN 切换顺序
- `observedAnSequence`：接收端实际观测到的 AN 切换序列
- `migrations`：链路迁移记录
- `summary`：总数、接受/丢弃数、按原因统计

丢弃原因：`no-key`（对端不同步，key 未就绪）、`key-deleted`（密钥提前删除）、
`wrong-key`（AN 重用后旧 SAK 帧命中新 key）、`replay`（PN 低于 replay window）、
`duplicate`（窗口内重复 PN）、`wrong-sci`（链路迁移后的旧 SCI 帧）。

## 测试覆盖

`test/simulator.test.js` 使用 `node:test`，覆盖：

- 双端轮换：新旧 SAK 并存期旧 AN 帧仍可用旧 key 接收
- replay window：窗口内乱序接受、重复/过旧 PN 丢弃、跳跃后窗口滑动
- 密钥失效：提前删除导致在途帧丢弃
- AN 重用：旧 SAK 帧命中重新安装的 AN，判为错误 key
- 链路迁移：旧 SCI 帧丢弃，key 随链路重新绑定
- 对端不同步：对端先切 AN，接收端 key 未就绪时丢帧、安装后恢复
- 同 tick 事件确定排序与报告汇总一致性

## 结构

```
src/simulator.js        核心模拟引擎（MacsecSimulator）
src/cli.js              命令行入口
test/simulator.test.js  node:test 测试
examples/rotation.json  示例场景（覆盖全部六种丢弃原因）
```
