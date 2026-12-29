'use strict';

const { parentPort, workerData } = require('node:worker_threads');
const addon = require(workerData.addonPath);

// Retain the object until environment teardown, independently of GC timing.
globalThis.liveReceiver = new addon.ReceiverFixture(workerData.round, true);
parentPort.postMessage({
  value: globalThis.liveReceiver.readAfterCallback(() => {}),
  drops: addon.trackedDropCount(),
});
