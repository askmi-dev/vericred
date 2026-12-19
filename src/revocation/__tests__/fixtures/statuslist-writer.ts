/**
 * Child process for the kill test (#44): assigns and revokes in a tight loop
 * until it is killed. Each confirmed step is printed, so the parent knows
 * which writes were reported durable before the kill.
 */
import { assignStatusIndex, revokeCredential } from '../../statuslist.js';

let i = 0;
for (;;) {
  const id = `kill-${i}`;
  assignStatusIndex(id, 'kill@example.com');
  if (i % 2 === 0) revokeCredential(id);
  process.stdout.write(`ok ${i}\n`);
  i++;
}
