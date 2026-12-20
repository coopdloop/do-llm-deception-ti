// Gives each visitor of the fake credential tool their own password, so a password that
// turns up later shows who it was handed to. Same formula as scripts/bait.py.
import crypto from 'crypto';

function password(r) {
  return crypto.createHmac('sha256', r.variables.bait_secret).update(r.remoteAddress).digest('hex').slice(0, 10);
}

export default { password };
