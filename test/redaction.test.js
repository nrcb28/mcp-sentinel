import test from 'node:test';
import assert from 'node:assert/strict';
import { redactSensitiveConfig, redactSensitiveText } from '../src/security/redaction.js';

test('redacts plain and encrypted PKCS#8 blocks', () => {
  for (const prefix of ['', 'ENCRYPTED ']) {
    const label = prefix + 'PRIVATE KEY';
    const sample = '-----BEGIN ' + label + '-----\nsample\n-----END ' + label + '-----';
    assert.equal(redactSensitiveText(sample), '[REDACTED_PRIVATE_KEY]');
  }
});

test('only a whole environment reference is safe to show', () => {
  const ref = '$' + '{MY_KEY}';
  const config = redactSensitiveConfig({ token: ref, password: ref + '-extra' });
  assert.equal(config.token, ref);
  assert.equal(config.password, '[REDACTED]');
});
