/**
 * MACsec 密钥轮换模拟器。
 *
 * 注意：本模块不执行任何真实的 MACsec 加密（无 AES-GCM、无真实 SAK 派生），
 * 所有帧、SAK、SCI 均为模拟标签，仅用于推演密钥轮换期间的状态机行为：
 * 每帧可用密钥、replay window 判定、AN 重用、密钥提前删除、链路迁移与对端不同步。
 */

export const FrameStatus = Object.freeze({
  ACCEPTED: 'accepted',
  DROPPED: 'dropped',
});

export const DropReason = Object.freeze({
  NO_KEY: 'no-key',
  KEY_DELETED: 'key-deleted',
  WRONG_KEY: 'wrong-key',
  REPLAY: 'replay',
  DUPLICATE: 'duplicate',
  WRONG_SCI: 'wrong-sci',
});

// 同一 tick 内的确定性事件优先级：先装 key，再迁移链路，再收帧，最后删 key。
const EVENT_PRIORITY = Object.freeze({
  install: 0,
  'link-migrate': 1,
  frame: 2,
  delete: 3,
});

export class MacsecSimulator {
  /**
   * @param {object} opts
   * @param {string} opts.sci 初始 Secure Channel 的 SCI
   * @param {number} [opts.replayWindow=32] 接收端 replay window 大小
   */
  constructor({ sci, replayWindow = 32 } = {}) {
    if (!sci) throw new Error('secure channel SCI is required');
    this.initialSci = sci;
    this.activeSci = sci;
    this.replayWindow = replayWindow;
    this.keys = new Map(); // keyId -> key record
    this.anIndex = new Map(); // `${sci}|${an}` -> 当前活跃 keyId
    this.anHistory = new Map(); // `${sci}|${an}` -> 历史 keyId 列表（含已删除）
    this.sakByKeyId = new Map(); // keyId -> sak（发送端可能使用接收端尚未安装的 key）
    this.switchOrder = []; // key 激活（安装）顺序
    this.migrations = [];
    this.results = [];
  }

  #anKey(sci, an) {
    return `${sci}|${an}`;
  }

  /** 注册 key chain 中的 SAK 标签（不安装，仅用于 wrong-key 判定）。 */
  registerSak(keyId, sak) {
    this.sakByKeyId.set(keyId, sak);
  }

  installKey({ keyId, sak, an, tick, sci }) {
    const boundSci = sci ?? this.activeSci;
    const key = {
      keyId,
      sak,
      an,
      sci: boundSci,
      installedAt: tick,
      deletedAt: null,
      rx: { nextPN: 1, seen: new Set() },
    };
    this.keys.set(keyId, key);
    this.registerSak(keyId, sak);
    const idx = this.#anKey(boundSci, an);
    this.anIndex.set(idx, keyId);
    if (!this.anHistory.has(idx)) this.anHistory.set(idx, []);
    this.anHistory.get(idx).push(keyId);
    this.switchOrder.push({ tick, an, keyId, sci: boundSci });
    return key;
  }

  deleteKey({ keyId, tick }) {
    const key = this.keys.get(keyId);
    if (!key || key.deletedAt !== null) return;
    key.deletedAt = tick;
    const idx = this.#anKey(key.sci, key.an);
    if (this.anIndex.get(idx) === keyId) this.anIndex.delete(idx);
  }

  /** 链路迁移：活跃 SCI 切换，存活的 key 随链路重新绑定到新 SCI。 */
  migrateLink({ toSci, tick }) {
    const fromSci = this.activeSci;
    if (fromSci === toSci) return;
    this.activeSci = toSci;
    this.migrations.push({ tick, fromSci, toSci });
    for (const key of this.keys.values()) {
      if (key.sci !== fromSci || key.deletedAt !== null) continue;
      const oldIdx = this.#anKey(fromSci, key.an);
      if (this.anIndex.get(oldIdx) === key.keyId) this.anIndex.delete(oldIdx);
      key.sci = toSci;
      const newIdx = this.#anKey(toSci, key.an);
      this.anIndex.set(newIdx, key.keyId);
      if (!this.anHistory.has(newIdx)) this.anHistory.set(newIdx, []);
      this.anHistory.get(newIdx).push(key.keyId);
    }
  }

  /**
   * 接收一帧（模拟帧），返回该帧的密钥与重放判定结果。
   * @param {object} frame
   * @param {string} frame.id 帧标识
   * @param {number} frame.tick 到达时刻
   * @param {number} frame.an 帧头携带的 AN
   * @param {number} frame.pn packet number
   * @param {string} [frame.sci] 帧的 SCI（缺省为初始 SCI）
   * @param {string} [frame.sakId] 发送端加密所用的 keyId（模拟标签）
   */
  receiveFrame({ id, tick, an, pn, sci, sakId }) {
    const frameSci = sci ?? this.initialSci;
    const base = { frameId: id, tick, sci: frameSci, an, pn };

    if (frameSci !== this.activeSci) {
      return this.#record({ ...base, status: FrameStatus.DROPPED, reason: DropReason.WRONG_SCI, keyId: null, wrongKey: false });
    }

    const idx = this.#anKey(frameSci, an);
    const keyId = this.anIndex.get(idx);
    if (!keyId) {
      const history = this.anHistory.get(idx) ?? [];
      const hadDeletedKey = history.some((kid) => this.keys.get(kid)?.deletedAt !== null);
      const reason = hadDeletedKey ? DropReason.KEY_DELETED : DropReason.NO_KEY;
      return this.#record({ ...base, status: FrameStatus.DROPPED, reason, keyId: null, wrongKey: false });
    }

    const key = this.keys.get(keyId);
    const senderSak = sakId !== undefined ? this.sakByKeyId.get(sakId) : undefined;
    if (senderSak !== undefined && senderSak !== key.sak) {
      // AN 已映射到新 SAK，而帧仍用旧 SAK 加密（AN 重用 / 对端不同步）。
      return this.#record({ ...base, status: FrameStatus.DROPPED, reason: DropReason.WRONG_KEY, keyId, wrongKey: true });
    }

    const rx = key.rx;
    if (pn < rx.nextPN) {
      return this.#record({ ...base, status: FrameStatus.DROPPED, reason: DropReason.REPLAY, keyId, wrongKey: false });
    }
    if (rx.seen.has(pn)) {
      return this.#record({ ...base, status: FrameStatus.DROPPED, reason: DropReason.DUPLICATE, keyId, wrongKey: false });
    }

    let windowJump = false;
    if (pn >= rx.nextPN + this.replayWindow) {
      windowJump = true;
      rx.nextPN = pn - this.replayWindow + 1;
      for (const seen of rx.seen) {
        if (seen < rx.nextPN) rx.seen.delete(seen);
      }
    }
    rx.seen.add(pn);
    return this.#record({ ...base, status: FrameStatus.ACCEPTED, reason: 'ok', keyId, wrongKey: false, windowJump });
  }

  #record(result) {
    this.results.push(result);
    return result;
  }

  /**
   * 按时间线运行完整场景。
   * @param {object} scenario
   * @param {Array} [scenario.keyChain] [{ keyId, sak, an, installedAt, deletedAt? }]
   * @param {Array} [scenario.events] 帧与链路事件，按 tick 归并排序
   * @returns {object} 报告
   */
  run({ keyChain = [], events = [] } = {}) {
    for (const k of keyChain) this.registerSak(k.keyId, k.sak);

    const timeline = [];
    for (const k of keyChain) {
      timeline.push({ tick: k.installedAt ?? 0, type: 'install', key: k });
      if (k.deletedAt !== null && k.deletedAt !== undefined) {
        timeline.push({ tick: k.deletedAt, type: 'delete', keyId: k.keyId });
      }
    }
    for (const e of events) timeline.push(e);

    const ordered = timeline
      .map((event, seq) => ({ event, seq }))
      .sort((a, b) =>
        a.event.tick - b.event.tick ||
        (EVENT_PRIORITY[a.event.type] ?? 99) - (EVENT_PRIORITY[b.event.type] ?? 99) ||
        a.seq - b.seq,
      )
      .map(({ event }) => event);

    for (const event of ordered) {
      switch (event.type) {
        case 'install':
          this.installKey({ ...event.key, tick: event.tick });
          break;
        case 'delete':
          this.deleteKey({ keyId: event.keyId, tick: event.tick });
          break;
        case 'link-migrate':
          this.migrateLink({ toSci: event.toSci, tick: event.tick });
          break;
        case 'frame':
          this.receiveFrame(event);
          break;
        default:
          throw new Error(`unknown event type: ${event.type}`);
      }
    }
    return this.report();
  }

  report() {
    const droppedFrames = this.results.filter((r) => r.status === FrameStatus.DROPPED);
    const wrongKeyFrames = this.results.filter((r) => r.wrongKey);
    const byReason = {};
    for (const r of droppedFrames) byReason[r.reason] = (byReason[r.reason] ?? 0) + 1;

    const observedAnSequence = [];
    for (const r of this.results) {
      if (r.status !== FrameStatus.ACCEPTED) continue;
      const last = observedAnSequence[observedAnSequence.length - 1];
      if (!last || last.an !== r.an) observedAnSequence.push({ tick: r.tick, an: r.an, keyId: r.keyId });
    }

    return {
      frames: this.results,
      droppedFrames,
      wrongKeyFrames,
      switchOrder: this.switchOrder,
      observedAnSequence,
      migrations: this.migrations,
      summary: {
        total: this.results.length,
        accepted: this.results.length - droppedFrames.length,
        dropped: droppedFrames.length,
        wrongKey: wrongKeyFrames.length,
        byReason,
      },
    };
  }
}
