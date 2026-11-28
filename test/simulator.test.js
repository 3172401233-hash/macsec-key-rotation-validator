import { test } from 'node:test';
import assert from 'node:assert/strict';
import { MacsecSimulator, FrameStatus, DropReason } from '../src/simulator.js';

const SCI = '00:1b:3f:aa:bb:cc:dd:ee/0001';

function makeSim(overrides = {}) {
  return new MacsecSimulator({ sci: SCI, replayWindow: 4, ...overrides });
}

function frameAt(sim, frame) {
  return sim.receiveFrame(frame);
}

test('双端轮换：新旧 SAK 并存期间旧 AN 帧仍可用旧 key 接收', () => {
  const sim = makeSim();
  const report = sim.run({
    keyChain: [
      { keyId: 'K1', sak: 'SAK-OLD', an: 0, installedAt: 0, deletedAt: 30 },
      { keyId: 'K2', sak: 'SAK-NEW', an: 1, installedAt: 10 },
    ],
    events: [
      // 并存期：两端各自用不同 AN 发送，接收端两个 key 都可用
      { tick: 12, type: 'frame', id: 'OLD-1', an: 0, pn: 1, sakId: 'K1' },
      { tick: 13, type: 'frame', id: 'NEW-1', an: 1, pn: 1, sakId: 'K2' },
      { tick: 14, type: 'frame', id: 'OLD-2', an: 0, pn: 2, sakId: 'K1' },
      // 旧 key 删除后，仍在途的旧 AN 帧被丢弃
      { tick: 31, type: 'frame', id: 'OLD-LATE', an: 0, pn: 3, sakId: 'K1' },
    ],
  });

  const byId = Object.fromEntries(report.frames.map((f) => [f.frameId, f]));
  assert.equal(byId['OLD-1'].status, FrameStatus.ACCEPTED);
  assert.equal(byId['OLD-1'].keyId, 'K1');
  assert.equal(byId['NEW-1'].status, FrameStatus.ACCEPTED);
  assert.equal(byId['NEW-1'].keyId, 'K2');
  assert.equal(byId['OLD-2'].status, FrameStatus.ACCEPTED);
  assert.equal(byId['OLD-LATE'].status, FrameStatus.DROPPED);
  assert.equal(byId['OLD-LATE'].reason, DropReason.KEY_DELETED);

  // 切换顺序：K1(AN0) -> K2(AN1)
  assert.deepEqual(
    report.switchOrder.map((s) => [s.an, s.keyId]),
    [[0, 'K1'], [1, 'K2']],
  );
  // 接收端实际观测到的 AN 切换序列
  assert.deepEqual(
    report.observedAnSequence.map((s) => s.an),
    [0, 1, 0],
  );
});

test('replay window：窗口内乱序接受，重复与过旧 PN 丢弃，跳跃后窗口滑动', () => {
  const sim = makeSim({ replayWindow: 4 });
  sim.installKey({ keyId: 'K1', sak: 'SAK-A', an: 0, tick: 0 });

  assert.equal(frameAt(sim, { id: 'F1', tick: 1, an: 0, pn: 1 }).status, FrameStatus.ACCEPTED);
  assert.equal(frameAt(sim, { id: 'F2', tick: 2, an: 0, pn: 3 }).status, FrameStatus.ACCEPTED);
  // 窗口内乱序（pn=2 < 3 但仍在窗口内且未见过）
  assert.equal(frameAt(sim, { id: 'F3', tick: 3, an: 0, pn: 2 }).status, FrameStatus.ACCEPTED);
  // 重放：pn=2 已接收
  const dup = frameAt(sim, { id: 'F4', tick: 4, an: 0, pn: 2 });
  assert.equal(dup.status, FrameStatus.DROPPED);
  assert.equal(dup.reason, DropReason.DUPLICATE);
  // 大幅跳跃：pn=10，窗口滑动到 nextPN = 10 - 4 + 1 = 7
  const jump = frameAt(sim, { id: 'F5', tick: 5, an: 0, pn: 10 });
  assert.equal(jump.status, FrameStatus.ACCEPTED);
  assert.equal(jump.windowJump, true);
  // pn=5 已低于 nextPN=7，判为 replay
  const replayed = frameAt(sim, { id: 'F6', tick: 6, an: 0, pn: 5 });
  assert.equal(replayed.status, FrameStatus.DROPPED);
  assert.equal(replayed.reason, DropReason.REPLAY);
  // 窗口内的 pn=8 仍可接受
  assert.equal(frameAt(sim, { id: 'F7', tick: 7, an: 0, pn: 8 }).status, FrameStatus.ACCEPTED);
});

test('密钥提前删除：在途帧因 key 失效被丢弃', () => {
  const sim = makeSim();
  const report = sim.run({
    keyChain: [{ keyId: 'K1', sak: 'SAK-A', an: 0, installedAt: 0, deletedAt: 5 }],
    events: [
      { tick: 3, type: 'frame', id: 'IN-TIME', an: 0, pn: 1, sakId: 'K1' },
      { tick: 6, type: 'frame', id: 'IN-FLIGHT', an: 0, pn: 2, sakId: 'K1' },
    ],
  });

  const byId = Object.fromEntries(report.frames.map((f) => [f.frameId, f]));
  assert.equal(byId['IN-TIME'].status, FrameStatus.ACCEPTED);
  assert.equal(byId['IN-FLIGHT'].status, FrameStatus.DROPPED);
  assert.equal(byId['IN-FLIGHT'].reason, DropReason.KEY_DELETED);
  assert.equal(report.summary.byReason[DropReason.KEY_DELETED], 1);
});

test('AN 重用：旧 SAK 加密的帧在 AN 重新安装后命中错误 key', () => {
  const sim = makeSim();
  const report = sim.run({
    keyChain: [
      { keyId: 'K1', sak: 'SAK-OLD', an: 0, installedAt: 0, deletedAt: 10 },
      { keyId: 'K3', sak: 'SAK-REUSED', an: 0, installedAt: 10 },
    ],
    events: [
      // 旧 SAK 加密的帧迟到，此时 AN0 已映射到 K3
      { tick: 12, type: 'frame', id: 'STALE', an: 0, pn: 9, sakId: 'K1' },
      // 新 SAK 的正常帧不受影响
      { tick: 13, type: 'frame', id: 'FRESH', an: 0, pn: 1, sakId: 'K3' },
    ],
  });

  const byId = Object.fromEntries(report.frames.map((f) => [f.frameId, f]));
  assert.equal(byId['STALE'].status, FrameStatus.DROPPED);
  assert.equal(byId['STALE'].reason, DropReason.WRONG_KEY);
  assert.equal(byId['STALE'].wrongKey, true);
  assert.equal(byId['STALE'].keyId, 'K3');
  assert.equal(byId['FRESH'].status, FrameStatus.ACCEPTED);
  assert.deepEqual(report.wrongKeyFrames.map((f) => f.frameId), ['STALE']);
});

test('链路迁移：旧 SCI 帧被丢弃，存活的 key 随链路绑定到新 SCI', () => {
  const sim = makeSim();
  const NEW_SCI = '00:1b:3f:aa:bb:cc:dd:ee/0002';
  const report = sim.run({
    keyChain: [{ keyId: 'K1', sak: 'SAK-A', an: 0, installedAt: 0 }],
    events: [
      { tick: 10, type: 'link-migrate', toSci: NEW_SCI },
      { tick: 11, type: 'frame', id: 'OLD-SCI', sci: SCI, an: 0, pn: 1, sakId: 'K1' },
      { tick: 12, type: 'frame', id: 'NEW-SCI', sci: NEW_SCI, an: 0, pn: 1, sakId: 'K1' },
    ],
  });

  const byId = Object.fromEntries(report.frames.map((f) => [f.frameId, f]));
  assert.equal(byId['OLD-SCI'].status, FrameStatus.DROPPED);
  assert.equal(byId['OLD-SCI'].reason, DropReason.WRONG_SCI);
  assert.equal(byId['NEW-SCI'].status, FrameStatus.ACCEPTED);
  assert.equal(byId['NEW-SCI'].keyId, 'K1');
  assert.deepEqual(report.migrations, [{ tick: 10, fromSci: SCI, toSci: NEW_SCI }]);
});

test('对端不同步：对端先切新 AN，接收端 key 未就绪时帧被丢弃，安装后恢复', () => {
  const sim = makeSim();
  const report = sim.run({
    keyChain: [
      { keyId: 'K1', sak: 'SAK-OLD', an: 0, installedAt: 0 },
      // 接收端 t=15 才装上 K2，但对端 t=8 就开始用 AN1 发送
      { keyId: 'K2', sak: 'SAK-NEW', an: 1, installedAt: 15 },
    ],
    events: [
      { tick: 8, type: 'frame', id: 'EARLY-1', an: 1, pn: 1, sakId: 'K2' },
      { tick: 9, type: 'frame', id: 'EARLY-2', an: 1, pn: 2, sakId: 'K2' },
      { tick: 16, type: 'frame', id: 'AFTER-INSTALL', an: 1, pn: 3, sakId: 'K2' },
    ],
  });

  const byId = Object.fromEntries(report.frames.map((f) => [f.frameId, f]));
  assert.equal(byId['EARLY-1'].reason, DropReason.NO_KEY);
  assert.equal(byId['EARLY-2'].reason, DropReason.NO_KEY);
  assert.equal(byId['AFTER-INSTALL'].status, FrameStatus.ACCEPTED);
  assert.equal(report.summary.byReason[DropReason.NO_KEY], 2);
});

test('同一 tick 的事件按 install < link-migrate < frame < delete 确定排序', () => {
  const sim = makeSim();
  // delete 与 install 在同一 tick：先装 K2 再删 K1，帧在两者之间之后处理
  const report = sim.run({
    keyChain: [
      { keyId: 'K1', sak: 'SAK-OLD', an: 0, installedAt: 0, deletedAt: 10 },
      { keyId: 'K2', sak: 'SAK-NEW', an: 1, installedAt: 10 },
    ],
    events: [{ tick: 10, type: 'frame', id: 'AT-SWITCH', an: 1, pn: 1, sakId: 'K2' }],
  });

  const atSwitch = report.frames.find((f) => f.frameId === 'AT-SWITCH');
  assert.equal(atSwitch.status, FrameStatus.ACCEPTED);
  assert.equal(atSwitch.keyId, 'K2');
});

test('report 汇总：丢弃帧、错误 key 帧与统计一致', () => {
  const sim = makeSim();
  const report = sim.run({
    keyChain: [
      { keyId: 'K1', sak: 'SAK-OLD', an: 0, installedAt: 0, deletedAt: 10 },
      { keyId: 'K2', sak: 'SAK-NEW', an: 0, installedAt: 10 },
    ],
    events: [
      { tick: 1, type: 'frame', id: 'OK', an: 0, pn: 1, sakId: 'K1' },
      { tick: 2, type: 'frame', id: 'DUP', an: 0, pn: 1, sakId: 'K1' },
      { tick: 11, type: 'frame', id: 'WRONG', an: 0, pn: 2, sakId: 'K1' },
      { tick: 12, type: 'frame', id: 'NOKEY', an: 2, pn: 1, sakId: 'K9' },
    ],
  });

  assert.equal(report.summary.total, 4);
  assert.equal(report.summary.accepted, 1);
  assert.equal(report.summary.dropped, 3);
  assert.equal(report.summary.wrongKey, 1);
  assert.deepEqual(
    report.droppedFrames.map((f) => f.frameId),
    ['DUP', 'WRONG', 'NOKEY'],
  );
  assert.deepEqual(
    report.wrongKeyFrames.map((f) => f.frameId),
    ['WRONG'],
  );
});
