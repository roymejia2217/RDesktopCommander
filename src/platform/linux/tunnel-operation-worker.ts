import { executeOperationWorker } from './tunnel-operation.js';

// The manager owns the worker lifetime. No caller pipe is needed for completion.
process.exitCode = await executeOperationWorker(process.argv.slice(2));
