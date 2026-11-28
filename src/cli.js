#!/usr/bin/env node
/**
 * CLI：从 JSON 场景文件运行 MACsec 密钥轮换模拟。
 * 用法: node src/cli.js <scenario.json> [--summary]
 * 所有帧均为模拟，不涉及真实加密。
 */
import { readFile } from 'node:fs/promises';
import { MacsecSimulator } from './simulator.js';

const [scenarioPath, ...flags] = process.argv.slice(2);
if (!scenarioPath) {
  console.error('用法: node src/cli.js <scenario.json> [--summary]');
  process.exit(1);
}

const scenario = JSON.parse(await readFile(scenarioPath, 'utf8'));
const simulator = new MacsecSimulator({
  sci: scenario.secureChannel.sci,
  replayWindow: scenario.replayWindow ?? 32,
});

const report = simulator.run({
  keyChain: scenario.keyChain ?? [],
  events: scenario.events ?? [],
});

const output = flags.includes('--summary')
  ? {
      summary: report.summary,
      switchOrder: report.switchOrder,
      observedAnSequence: report.observedAnSequence,
      migrations: report.migrations,
      droppedFrames: report.droppedFrames,
      wrongKeyFrames: report.wrongKeyFrames,
    }
  : report;

console.log(JSON.stringify(output, null, 2));
