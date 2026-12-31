import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { bytesToHex, hexToBytes, randomBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { openSealed, sealTo, type Recipient } from './crypto';

/**
 * Notes of a chat's board, sealed the way the app does it (rattus-messenger,
 * lib/board.ts). Every saved version has a key of its own, sealed to the
 * members, and carries the key of the version before it.
 */
export const MAX_NOTE_TITLE = 100;
export const MAX_NOTE_TEXT = 20_000;

/** Who edits a note besides its author and the admins. */
export type NoteAccess = 'staff' | 'chosen' | 'all';

/** What the board's list shows. */
export type NoteSummary = {
  id: number;
  chatId: number;
  title: string;
  /** The first words of the text. */
  preview: string;
  version: number;
  access: NoteAccess;
  editedAt: string;
  editedBy: { id: number; name: string | null; username: string | null } | null;
  /** Whether the bot may change it. */
  canEdit: boolean;
  /** True until a member's app passes the bot the note's key. */
  closed: boolean;
};

/** `text` is markdown: headings, **bold**, _italic_, lists, `- [ ]` boxes, links. */
export type Note = NoteSummary & { text: string };

export type NoteText = { title: string; text: string };

/** Something changed on a board the bot is on. */
export type BoardChange = { chatId: number; noteId: number | null; deleted: boolean };

/** A note as the server keeps it. */
export type WireNote = {
  id: number;
  chatId: number;
  head: string;
  body?: string;
  encryption: 'server' | 'e2ee';
  sealedKey: string | null;
  version: number;
  access: NoteAccess;
  editedAt: string;
  editedBy: NoteSummary['editedBy'];
  canEdit: boolean;
};

export type SealedNote = { head: string; body: string; keys?: Record<string, string> };

const seal = (key: Uint8Array, text: string): string => {
  const nonce = randomBytes(24);

  return `${bytesToHex(nonce)}:${bytesToHex(xchacha20poly1305(key, nonce).encrypt(utf8ToBytes(text)))}`;
};

const open = (key: Uint8Array, sealed: string): string => {
  const [nonce, cipher] = sealed.split(':');

  return new TextDecoder().decode(
    xchacha20poly1305(key, hexToBytes(nonce ?? '')).decrypt(hexToBytes(cipher ?? '')),
  );
};

/** The text without its markdown marks, on one line. */
const previewOf = (text: string): string => {
  const words = text
    .split('\n')
    .map((line) =>
      line
        .replace(/^\s*(#{1,6}\s+|>\s?|[-*+]\s+(\[[ xX]\]\s+)?|-{3,}\s*$|```.*$)/, '')
        .replace(/\[([^\]]+)\]\([^)]+\)/g, '$1')
        .replace(/\*\*|~~|\|\||`/g, '')
        .trim(),
    )
    .filter(Boolean)
    .join(' · ');

  return words.length > 120 ? words.slice(0, 120).trimEnd() + '…' : words;
};

/** The key of this version, hex; null in channels, or when none was given yet. */
export const noteKeyOf = (note: WireNote, secretKeyHex: string): string | null =>
  note.sealedKey ? bytesToHex(openSealed(note.sealedKey, secretKeyHex)) : null;

export const openNote = (note: WireNote, secretKeyHex: string): Note => {
  const key = note.encryption === 'server' ? null : noteKeyOf(note, secretKeyHex);
  const closed = note.encryption !== 'server' && !key;
  const read = (part: string | undefined) =>
    closed || !part ? {} : JSON.parse(key ? open(hexToBytes(key), part) : part);
  const head = read(note.head);
  const body = read(note.body);

  return {
    id: note.id,
    chatId: note.chatId,
    title: String(head.title ?? ''),
    preview: String(head.preview ?? ''),
    text: String(body.text ?? ''),
    version: note.version,
    access: note.access,
    editedAt: note.editedAt,
    editedBy: note.editedBy,
    canEdit: note.canEdit,
    closed,
  };
};

/** `recipients` null: a channel, whose notes the server seals. */
export const sealNote = (
  { title, text }: NoteText,
  recipients: Recipient[] | null,
  previousKey: string | null = null,
): SealedNote => {
  if (title.length > MAX_NOTE_TITLE) throw new Error(`A title is at most ${MAX_NOTE_TITLE} characters`);
  if (text.length > MAX_NOTE_TEXT) throw new Error(`A note is at most ${MAX_NOTE_TEXT} characters`);

  const head = JSON.stringify({ title, preview: previewOf(text) });

  if (!recipients) return { head, body: JSON.stringify({ text }) };

  const key = randomBytes(32);

  return {
    head: seal(key, head),
    body: seal(key, JSON.stringify({ text, previousKey: previousKey ?? undefined })),
    keys: Object.fromEntries(recipients.map((one) => [String(one.userId), sealTo(one.publicKey, key)])),
  };
};
