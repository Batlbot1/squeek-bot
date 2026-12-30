import { test } from 'node:test';
import assert from 'node:assert/strict';
import { x25519 } from '@noble/curves/ed25519.js';
import { bytesToHex } from '@noble/hashes/utils.js';
import { noteKeyOf, openNote, sealNote, type SealedNote, type WireNote } from '../src/board';

const pair = () => {
  const { secretKey, publicKey } = x25519.keygen();

  return { secretKey: bytesToHex(secretKey), publicKey: bytesToHex(publicKey) };
};

const wire = (sealed: SealedNote, userId: string, encryption: WireNote['encryption'] = 'e2ee'): WireNote => ({
  id: 1,
  chatId: 2,
  head: sealed.head,
  body: sealed.body,
  encryption,
  sealedKey: sealed.keys?.[userId] ?? null,
  version: 1,
  access: 'staff',
  editedAt: '',
  editedBy: null,
  canEdit: true,
});

test('a note opens for every member and nobody else', () => {
  const [anna, bot, stranger] = [pair(), pair(), pair()];
  const sealed = sealNote({ title: 'Shopping', text: '# Today\n- [ ] **cheese**' }, [
    { userId: 1, publicKey: anna.publicKey },
    { userId: 42, publicKey: bot.publicKey },
  ]);

  for (const [id, who] of [['1', anna], ['42', bot]] as const) {
    const note = openNote(wire(sealed, id), who.secretKey);

    assert.equal(note.title, 'Shopping');
    assert.equal(note.text, '# Today\n- [ ] **cheese**');
    assert.equal(note.preview, 'Today · cheese');
  }

  assert.throws(() => openNote(wire(sealed, '1'), stranger.secretKey));
  assert.equal(sealed.body.includes('cheese'), false);
});

test('the next version carries the key of this one', () => {
  const bot = pair();
  const members = [{ userId: 42, publicKey: bot.publicKey }];
  const first = wire(sealNote({ title: 'a', text: 'one' }, members), '42');
  const key = noteKeyOf(first, bot.secretKey);
  const second = sealNote({ title: 'a', text: 'two' }, members, key);

  assert.match(String(key), /^[0-9a-f]{64}$/);
  assert.equal(openNote(wire(second, '42'), bot.secretKey).text, 'two');
});

test('a channel note is plain, one without a key is closed, a long one is refused', () => {
  const bot = pair();
  const plain = sealNote({ title: 'Rules', text: 'Be kind' }, null);

  assert.equal(openNote(wire(plain, '42', 'server'), bot.secretKey).text, 'Be kind');
  assert.equal(openNote(wire(plain, '42'), bot.secretKey).closed, true);
  assert.throws(() => sealNote({ title: '', text: 'x'.repeat(20_001) }, null));
});
