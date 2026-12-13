import { describe, it, expect } from 'vitest';
import {
  splitSecret,
  reconstructSecret,
  reconstructSecretStrict,
  ShamirValidationError,
  shareToWords,
  wordsToShare,
  shareToWordsV3,
  wordsToShareV3,
  decodeWordsEnvelope,
  splitSecretToWordsV3,
  reconstructWordsV3,
  ShamirShare,
} from '../src/index.js';
import { wordlist as BIP39_WORDLIST } from '@scure/bip39/wordlists/english.js';

describe('shamir-words', () => {
  // A known 16-byte secret (128-bit, standard for 12-word mnemonic entropy)
  const secret16 = new Uint8Array([
    0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe,
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
  ]);

  // A 32-byte secret (256-bit)
  const secret32 = new Uint8Array([
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
    0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
    0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88,
    0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00,
  ]);

  describe('split and reconstruct', () => {
    it('reconstructs a 16-byte secret with 2-of-3', () => {
      const shares = splitSecret(secret16, 2, 3);
      expect(shares).toHaveLength(3);
      expect(shares[0]!.threshold).toBe(2);
      const recovered = reconstructSecret(shares, 2);
      expect(recovered).toEqual(secret16);
    });

    it('reconstructs a 16-byte secret with 3-of-5', () => {
      const shares = splitSecret(secret16, 3, 5);
      expect(shares).toHaveLength(5);
      expect(shares[0]!.threshold).toBe(3);
      const recovered = reconstructSecret(shares, 3);
      expect(recovered).toEqual(secret16);
    });

    it('any 2 of 3 shares reconstruct (all 3 combinations)', () => {
      const shares = splitSecret(secret16, 2, 3);
      expect(reconstructSecret([shares[0]!, shares[1]!], 2)).toEqual(secret16);
      expect(reconstructSecret([shares[0]!, shares[2]!], 2)).toEqual(secret16);
      expect(reconstructSecret([shares[1]!, shares[2]!], 2)).toEqual(secret16);
    });

    it('any 3 of 5 shares reconstruct (all 10 combinations)', () => {
      const shares = splitSecret(secret16, 3, 5);
      const combos = [
        [0, 1, 2], [0, 1, 3], [0, 1, 4], [0, 2, 3], [0, 2, 4],
        [0, 3, 4], [1, 2, 3], [1, 2, 4], [1, 3, 4], [2, 3, 4],
      ];
      for (const [a, b, c] of combos) {
        expect(reconstructSecret([shares[a!]!, shares[b!]!, shares[c!]!], 3)).toEqual(secret16);
      }
    });

    it('fewer shares than threshold gives wrong result', () => {
      const shares = splitSecret(secret16, 2, 3);
      const singleShareData = shares[0]!.data;
      const matches = secret16.every((b, i) => b === singleShareData[i]);
      expect(matches).toBe(false);
    });

    it('works with 32-byte secrets (256-bit)', () => {
      const shares = splitSecret(secret32, 3, 5);
      const recovered = reconstructSecret(shares, 3);
      expect(recovered).toEqual(secret32);
    });

    it('shares are different from each other', () => {
      const shares = splitSecret(secret16, 2, 3);
      for (let i = 0; i < shares.length; i++) {
        for (let j = i + 1; j < shares.length; j++) {
          const same = shares[i]!.data.every((b, idx) => b === shares[j]!.data[idx]);
          expect(same).toBe(false);
        }
      }
    });

    it('shares are different from the original secret', () => {
      const shares = splitSecret(secret16, 2, 3);
      for (const share of shares) {
        const same = share.data.every((b, idx) => b === secret16[idx]);
        expect(same).toBe(false);
      }
    });
  });

  describe('validation', () => {
    it('throws when threshold < 2', () => {
      expect(() => splitSecret(secret16, 1, 3)).toThrow('Threshold must be in [2, 255]');
    });

    it('throws when shares < threshold', () => {
      expect(() => splitSecret(secret16, 4, 3)).toThrow('>= threshold');
    });

    it('throws when shares > 255', () => {
      expect(() => splitSecret(secret16, 2, 256)).toThrow('<= 255');
    });

    it('throws when not enough shares for reconstruction', () => {
      const shares = splitSecret(secret16, 3, 5);
      expect(() => reconstructSecret([shares[0]!, shares[1]!], 3)).toThrow('Need at least 3');
    });

    it('throws when a share has ID 0', () => {
      const shares = splitSecret(secret16, 2, 3);
      const zeroIdShare = { id: 0, threshold: 2, data: shares[0]!.data } as ShamirShare;
      expect(() => reconstructSecret([zeroIdShare, shares[1]!], 2)).toThrow('must be an integer in [1, 255]');
    });

    it('throws when share ID exceeds 255', () => {
      const shares = splitSecret(secret16, 2, 3);
      const badShare = { id: 256, threshold: 2, data: shares[0]!.data } as ShamirShare;
      expect(() => reconstructSecret([badShare, shares[1]!], 2)).toThrow('must be an integer in [1, 255]');
    });

    it('throws when shares have inconsistent data lengths', () => {
      const shares16 = splitSecret(secret16, 2, 3);
      const shares32 = splitSecret(secret32, 2, 3);
      expect(() => reconstructSecret([shares16[0]!, shares32[1]!], 2)).toThrow('Inconsistent share lengths');
    });
  });

  describe('BIP-39 word encoding', () => {
    it('shareToWords produces words all in the BIP-39 wordlist', () => {
      const shares = splitSecret(secret16, 2, 3);
      for (const share of shares) {
        const words = shareToWords(share);
        for (const word of words) {
          expect(BIP39_WORDLIST).toContain(word);
        }
      }
    });

    it('shareToWords -> wordsToShare roundtrips', () => {
      const shares = splitSecret(secret16, 2, 3);
      for (const share of shares) {
        const words = shareToWords(share);
        const recovered = wordsToShare(words);
        expect(recovered.id).toBe(share.id);
        expect(recovered.threshold).toBe(share.threshold);
        expect(recovered.data).toEqual(share.data);
      }
    });

    it('roundtrips with 32-byte secret shares', () => {
      const shares = splitSecret(secret32, 3, 5);
      for (const share of shares) {
        const words = shareToWords(share);
        const recovered = wordsToShare(words);
        expect(recovered.id).toBe(share.id);
        expect(recovered.threshold).toBe(share.threshold);
        expect(recovered.data).toEqual(share.data);
      }
    });

    it('wordsToShare throws on empty word list', () => {
      expect(() => wordsToShare([])).toThrow('Cannot decode empty word list');
    });

    it('full pipeline: split -> words -> reconstruct', () => {
      const shares = splitSecret(secret16, 2, 3);
      const wordShares = shares.map(shareToWords);
      const recoveredShares = wordShares.map(wordsToShare);
      const recovered = reconstructSecret(recoveredShares, 2);
      expect(recovered).toEqual(secret16);
    });

    it('roundtrips large secrets (48 bytes) without bit overflow', () => {
      const largeSecret = new Uint8Array(48);
      for (let i = 0; i < 48; i++) largeSecret[i] = (i * 7 + 13) & 0xff;

      const shares = splitSecret(largeSecret, 3, 5);
      for (const share of shares) {
        const words = shareToWords(share);
        const recovered = wordsToShare(words);
        expect(recovered.id).toBe(share.id);
        expect(recovered.threshold).toBe(share.threshold);
        expect(recovered.data).toEqual(share.data);
      }

      const wordShares = shares.map(shareToWords);
      const recoveredShares = wordShares.map(wordsToShare);
      const recovered = reconstructSecret(recoveredShares.slice(0, 3), 3);
      expect(recovered).toEqual(largeSecret);
    });

    it('roundtrips all previously-affected secret lengths (phantom byte regression)', () => {
      const affectedLengths = [2, 6, 9, 13, 17, 20, 24, 28, 31, 35, 39, 42, 46, 50, 53, 57, 61, 64];
      for (const len of affectedLengths) {
        const secret = new Uint8Array(len);
        for (let i = 0; i < len; i++) secret[i] = (i * 13 + 7) & 0xff;

        const shares = splitSecret(secret, 2, 3);
        const wordShares = shares.map(shareToWords);
        const recoveredShares = wordShares.map(wordsToShare);
        const recovered = reconstructSecret(recoveredShares, 2);
        expect(recovered).toEqual(secret);
      }
    });

    it('roundtrips 1-byte secret through full pipeline', () => {
      const secret = new Uint8Array([0x42]);
      const shares = splitSecret(secret, 2, 3);
      const wordShares = shares.map(shareToWords);
      const recoveredShares = wordShares.map(wordsToShare);
      const recovered = reconstructSecret(recoveredShares, 2);
      expect(recovered).toEqual(secret);
    });

    it('roundtrips boundary share IDs (1, 128, 255) through words', () => {
      const shares = splitSecret(secret16, 2, 255);
      for (const id of [1, 128, 255]) {
        const share = shares[id - 1]!;
        expect(share.id).toBe(id);
        const words = shareToWords(share);
        const recovered = wordsToShare(words);
        expect(recovered.id).toBe(id);
        expect(recovered.data).toEqual(share.data);
      }
    });

    it('wordsToShare handles case-insensitive input', () => {
      const shares = splitSecret(secret16, 2, 3);
      const words = shareToWords(shares[0]!);
      const upperWords = words.map(w => w.toUpperCase());
      const recovered = wordsToShare(upperWords);
      expect(recovered.id).toBe(shares[0]!.id);
      expect(recovered.data).toEqual(shares[0]!.data);
    });

    it('wordsToShare preserves threshold from encoding', () => {
      const shares3 = splitSecret(secret16, 3, 5);
      const words = shareToWords(shares3[0]!);
      const recovered = wordsToShare(words);
      expect(recovered.threshold).toBe(3);

      const shares5 = splitSecret(secret16, 5, 5);
      const words5 = shareToWords(shares5[0]!);
      const recovered5 = wordsToShare(words5);
      expect(recovered5.threshold).toBe(5);
    });

    it('wordsToShare detects corrupted words via checksum', () => {
      const shares = splitSecret(secret16, 2, 3);
      const words = shareToWords(shares[0]!);
      // Replace a middle word — try multiple replacements to avoid the ~1/256
      // chance that a single swap produces a coincidentally valid checksum.
      const middleIdx = Math.floor(words.length / 2);
      const original = words[middleIdx]!;
      const candidates = ['abandon', 'ability', 'able', 'about', 'above']
        .filter(w => w !== original);
      let threw = false;
      for (const replacement of candidates) {
        const corrupted = [...words];
        corrupted[middleIdx] = replacement;
        try {
          wordsToShare(corrupted);
        } catch {
          threw = true;
          break;
        }
      }
      expect(threw).toBe(true);
    });
  });

  describe('versioned word envelope v3', () => {
    it('carries a magic, version, and payload meaning without changing the v2 encoder', () => {
      const share = splitSecret(secret32, 2, 3)[0]!;
      const legacyBefore = shareToWords(share);
      const words = shareToWordsV3(share, { payloadKind: 'raw-nsec-v1', secret: secret32 });

      expect(words).not.toEqual(legacyBefore);
      expect(shareToWords(share)).toEqual(legacyBefore);
      const decoded = wordsToShareV3(words);
      expect(decoded.formatVersion).toBe(3);
      expect(decoded.payloadKind).toBe('raw-nsec-v1');
      expect(decoded.secretFingerprint).toMatch(/^[0-9a-f]{16}$/);
      expect(decoded.share).toEqual(share);
    });

    it('labels ForgeSworn recovery-word payloads explicitly', () => {
      const share = splitSecret(secret16, 2, 3)[1]!;
      const words = shareToWordsV3(share, {
        payloadKind: 'forgesworn-recovery-words-v1',
        secret: secret16,
      });
      expect(wordsToShareV3(words).payloadKind).toBe('forgesworn-recovery-words-v1');
    });

    it('offers an explicit migration decoder for both v2 and v3', () => {
      const share = splitSecret(secret16, 2, 3)[0]!;
      const legacy = decodeWordsEnvelope(shareToWords(share));
      expect(legacy.formatVersion).toBe(2);
      expect(legacy.payloadKind).toBe('opaque');
      expect(legacy.secretFingerprint).toBeNull();
      expect(legacy.share).toEqual(share);

      const v3 = decodeWordsEnvelope(shareToWordsV3(share, {
        payloadKind: 'nsec-tree-root-v1',
        secret: secret16,
      }));
      expect(v3.formatVersion).toBe(3);
      expect(v3.payloadKind).toBe('nsec-tree-root-v1');
    });

    it('rejects corruption and refuses to reinterpret it as a legacy share', () => {
      const share = splitSecret(secret32, 2, 3)[0]!;
      const words = shareToWordsV3(share, { payloadKind: 'raw-nsec-v1', secret: secret32 });
      const corrupted = [...words];
      const at = Math.floor(words.length / 2);
      corrupted[at] = corrupted[at] === 'abandon' ? 'ability' : 'abandon';
      expect(() => wordsToShareV3(corrupted)).toThrow();
      expect(() => decodeWordsEnvelope(corrupted)).toThrow();
    });

    it('safely splits and reconstructs a typed secret', () => {
      const wordShares = splitSecretToWordsV3(secret32, 2, 3, {
        payloadKind: 'raw-nsec-v1',
      });
      const recovered = reconstructWordsV3(wordShares.slice(0, 2));

      expect(recovered.payloadKind).toBe('raw-nsec-v1');
      expect(recovered.secretFingerprint).toMatch(/^[0-9a-f]{16}$/);
      expect(recovered.secret).toEqual(secret32);
      recovered.secret.fill(0);
    });

    it('rejects individually valid shares from different split operations', () => {
      const first = splitSecretToWordsV3(secret32, 2, 3, { payloadKind: 'raw-nsec-v1' });
      const second = splitSecretToWordsV3(secret32, 2, 3, { payloadKind: 'raw-nsec-v1' });

      expect(() => reconstructWordsV3([first[0]!, second[1]!])).toThrow(/fingerprint/i);
    });

    it('rejects shares with different payload meanings before reconstruction', () => {
      const raw = splitSecretToWordsV3(secret32, 2, 3, { payloadKind: 'raw-nsec-v1' });
      const tree = splitSecretToWordsV3(secret32, 2, 3, { payloadKind: 'nsec-tree-root-v1' });

      expect(() => reconstructWordsV3([raw[0]!, tree[1]!])).toThrow(/payload kind/i);
    });
  });

  describe('security: splitSecret input validation', () => {
    it('throws on empty secret', () => {
      expect(() => splitSecret(new Uint8Array(0), 2, 3)).toThrow('must not be empty');
    });

    it('throws on non-Uint8Array secret', () => {
      expect(() => splitSecret([0xDE, 0xAD] as unknown as Uint8Array, 2, 3)).toThrow('must be a Uint8Array');
    });

    it('throws on non-integer threshold', () => {
      expect(() => splitSecret(secret16, 2.5, 3)).toThrow('safe integers');
      expect(() => splitSecret(secret16, NaN, 3)).toThrow('safe integers');
      expect(() => splitSecret(secret16, Infinity, 3)).toThrow('safe integers');
    });

    it('throws on non-integer shares', () => {
      expect(() => splitSecret(secret16, 2, 3.5)).toThrow('safe integers');
      expect(() => splitSecret(secret16, 2, NaN)).toThrow('safe integers');
    });
  });

  describe('security: reconstructSecret input validation', () => {
    it('throws on threshold < 2', () => {
      const shares = splitSecret(secret16, 2, 3);
      expect(() => reconstructSecret(shares, 1)).toThrow('integer >= 2');
      expect(() => reconstructSecret(shares, 0)).toThrow('integer >= 2');
    });

    it('throws on non-integer threshold', () => {
      const shares = splitSecret(secret16, 2, 3);
      expect(() => reconstructSecret(shares, 2.5)).toThrow('integer >= 2');
      expect(() => reconstructSecret(shares, NaN)).toThrow('integer >= 2');
    });

    it('throws on negative threshold', () => {
      const shares = splitSecret(secret16, 2, 3);
      expect(() => reconstructSecret(shares, -1)).toThrow('integer >= 2');
    });

    it('throws on negative share ID', () => {
      const shares = splitSecret(secret16, 2, 3);
      const bad = { id: -1, threshold: 2, data: shares[0]!.data } as ShamirShare;
      expect(() => reconstructSecret([bad, shares[1]!], 2)).toThrow('must be an integer in [1, 255]');
    });

    it('throws on NaN share ID', () => {
      const shares = splitSecret(secret16, 2, 3);
      const bad = { id: NaN, threshold: 2, data: shares[0]!.data } as ShamirShare;
      expect(() => reconstructSecret([bad, shares[1]!], 2)).toThrow('must be an integer in [1, 255]');
    });

    it('throws on duplicate share IDs', () => {
      const shares = splitSecret(secret16, 2, 3);
      const dup: ShamirShare[] = [shares[0]!, { id: shares[0]!.id, threshold: 2, data: shares[1]!.data }];
      expect(() => reconstructSecret(dup, 2)).toThrow('Duplicate share IDs');
    });

    it('throws on share with missing data property', () => {
      const shares = splitSecret(secret16, 2, 3);
      const bad = { id: 1, threshold: 2 } as unknown as ShamirShare;
      expect(() => reconstructSecret([bad, shares[1]!], 2)).toThrow('Uint8Array');
    });

    it('throws on null share in array', () => {
      const shares = splitSecret(secret16, 2, 3);
      expect(() => reconstructSecret([null as unknown as ShamirShare, shares[1]!], 2)).toThrow('object');
    });
  });

  describe('security: shareToWords input validation', () => {
    it('throws on share ID 0', () => {
      const shares = splitSecret(secret16, 2, 3);
      expect(() => shareToWords({ id: 0, threshold: 2, data: shares[0]!.data })).toThrow('integer in [1, 255]');
    });

    it('throws on share ID 256 (prevents silent Uint8Array truncation)', () => {
      const shares = splitSecret(secret16, 2, 3);
      expect(() => shareToWords({ id: 256, threshold: 2, data: shares[0]!.data })).toThrow('integer in [1, 255]');
    });

    it('throws on invalid threshold in share', () => {
      const shares = splitSecret(secret16, 2, 3);
      expect(() => shareToWords({ id: 1, threshold: 1, data: shares[0]!.data })).toThrow('threshold');
      expect(() => shareToWords({ id: 1, threshold: 0, data: shares[0]!.data })).toThrow('threshold');
    });

    it('throws on empty share data', () => {
      expect(() => shareToWords({ id: 1, threshold: 2, data: new Uint8Array(0) })).toThrow('non-empty');
    });
  });

  describe('security: wordsToShare input validation', () => {
    it('throws on unknown BIP-39 word with position info', () => {
      expect(() => wordsToShare(['abandon', 'notaword', 'ability'])).toThrow('position 2');
    });

    it('throws on non-array input', () => {
      expect(() => wordsToShare('abandon ability' as unknown as string[])).toThrow('must be an array');
    });

    it('throws on truncated word list', () => {
      const shares = splitSecret(secret16, 2, 3);
      const words = shareToWords(shares[0]!);
      const truncated = words.slice(0, 2);
      expect(() => wordsToShare(truncated)).toThrow();
    });

    it('throws on non-string word element', () => {
      expect(() => wordsToShare([42 as unknown as string, 'abandon'])).toThrow('must be a string');
    });

    it('handles words with leading/trailing whitespace', () => {
      const shares = splitSecret(secret16, 2, 3);
      const words = shareToWords(shares[0]!);
      const paddedWords = words.map(w => `  ${w}  `);
      const recovered = wordsToShare(paddedWords);
      expect(recovered.id).toBe(shares[0]!.id);
      expect(recovered.data).toEqual(shares[0]!.data);
    });

    it('rejects appended words (non-canonical encoding)', () => {
      const shares = splitSecret(secret16, 2, 3);
      const words = shareToWords(shares[0]!);
      const appended = [...words, 'abandon'];
      expect(() => wordsToShare(appended)).toThrow('Expected');
    });

    it('rejects last-word padding bit tampering', () => {
      const secret = new Uint8Array([0x42]);
      const shares = splitSecret(secret, 2, 3);
      const words = shareToWords(shares[0]!);
      const lastIdx = BIP39_WORDLIST.indexOf(words[words.length - 1]!);
      const tampered = [...words.slice(0, -1), BIP39_WORDLIST[lastIdx ^ 1]!];
      expect(() => wordsToShare(tampered)).toThrow();
    });

    it('rejects non-canonical last word with altered phantom-byte padding', () => {
      // For data [1,2,3] id=1 threshold=2, payload+checksum is 7 bytes = 56 bits,
      // which needs ceil(56/11) = 6 words = 66 bits, leaving 10 padding bits.
      // Changing the last word to a different one with the same upper bit but
      // different padding bits must be rejected.
      const share: ShamirShare = { id: 1, threshold: 2, data: new Uint8Array([1, 2, 3]) };
      const canonical = shareToWords(share);
      const lastIdx = BIP39_WORDLIST.indexOf(canonical[canonical.length - 1]!);
      // Flip a low padding bit (bit 0) — same upper bits, different padding
      const altIdx = lastIdx ^ 0x02;
      if (altIdx < BIP39_WORDLIST.length && altIdx !== lastIdx) {
        const altered = [...canonical.slice(0, -1), BIP39_WORDLIST[altIdx]!];
        expect(() => wordsToShare(altered)).toThrow();
      }
    });
  });

  describe('security: reconstructSecret zero-length data', () => {
    it('rejects shares with zero-length data', () => {
      const emptyShares: ShamirShare[] = [
        { id: 1, threshold: 2, data: new Uint8Array(0) },
        { id: 2, threshold: 2, data: new Uint8Array(0) },
      ];
      expect(() => reconstructSecret(emptyShares, 2)).toThrow('must not be empty');
    });
  });

  describe('security: boundary conditions', () => {
    it('throws when caller threshold mismatches embedded share threshold', () => {
      // shamir-core 1.0.3+ validates the caller-supplied threshold against share metadata.
      const shares = splitSecret(secret16, 3, 5);
      expect(() => reconstructSecret(shares.slice(0, 2), 2)).toThrow('does not match supplied threshold');
    });

    it('throws when a share has a mutated threshold field', () => {
      const shares = splitSecret(secret16, 3, 5);
      const mutated = shares.slice(0, 3).map(s => ({ ...s }));
      mutated[1]!.threshold = 5; // tamper one share
      expect(() => reconstructSecret(mutated, 3)).toThrow('does not match supplied threshold');
    });

    it('n-of-n scheme works (2-of-2)', () => {
      const shares = splitSecret(secret16, 2, 2);
      const recovered = reconstructSecret(shares, 2);
      expect(recovered).toEqual(secret16);
    });

    it('all-zero secret roundtrips correctly', () => {
      const zeroSecret = new Uint8Array(16);
      const shares = splitSecret(zeroSecret, 2, 3);
      const recovered = reconstructSecret(shares, 2);
      expect(recovered).toEqual(zeroSecret);
    });

    it('all-0xFF secret roundtrips correctly', () => {
      const ffSecret = new Uint8Array(16).fill(0xff);
      const shares = splitSecret(ffSecret, 2, 3);
      const recovered = reconstructSecret(shares, 2);
      expect(recovered).toEqual(ffSecret);
    });

    it('255-byte secret roundtrips through full pipeline', () => {
      const maxSecret = new Uint8Array(255);
      for (let i = 0; i < 255; i++) maxSecret[i] = i & 0xff;
      const shares = splitSecret(maxSecret, 2, 3);
      const wordShares = shares.map(shareToWords);
      const recoveredShares = wordShares.map(wordsToShare);
      const recovered = reconstructSecret(recoveredShares, 2);
      expect(recovered).toEqual(maxSecret);
    });

    it('extra shares beyond threshold still reconstruct correctly', () => {
      const shares = splitSecret(secret16, 3, 5);
      const recovered = reconstructSecret(shares, 3);
      expect(recovered).toEqual(secret16);
    });
  });

  describe('security: secret length limits', () => {
    it('splitSecret allows secrets > 255 bytes (no encoding constraint)', () => {
      // The 255-byte limit is a BIP-39 encoding constraint, not a maths constraint.
      // splitSecret (from shamir-core) accepts secrets of any length.
      const big = new Uint8Array(256);
      expect(() => splitSecret(big, 2, 3)).not.toThrow();
    });

    it('shareToWords rejects share data > 255 bytes (BIP-39 encoding constraint)', () => {
      // The single-byte length prefix in the wire format limits share data to 255 bytes.
      const big = new Uint8Array(256).fill(0x42);
      const share = { id: 1, threshold: 2, data: big };
      expect(() => shareToWords(share)).toThrow('255 bytes');
    });

    it('roundtrips a 200-byte secret through full pipeline', () => {
      const secret = new Uint8Array(200);
      for (let i = 0; i < 200; i++) secret[i] = (i * 11 + 3) & 0xff;
      const shares = splitSecret(secret, 2, 3);
      const wordShares = shares.map(shareToWords);
      const recoveredShares = wordShares.map(wordsToShare);
      const recovered = reconstructSecret(recoveredShares, 2);
      expect(recovered).toEqual(secret);
    });
  });
});

describe('recovery with matching thresholds', () => {
  // Fixed shares of [42] from f(x) = 42 + x + x², encoded with shamir-words 1.2.0.
  it('recovers existing v2 and v3 words without changing their encoding', () => {
    const v2 = [
      'absurd blossom enhance project',
      'absurd blossom mention theme',
      'absurd blossom sleep scale',
    ].map(text => text.split(' '));
    const v3 = [
      'able crater school abandon awake level van admit put plate oval car poet practice little parade',
      'able crater school abandon awake license van admit put plate oval car soup liberty cabbage parade',
      'able crater school abandon awake like van admit put plate oval car soul vote thunder length',
    ].map(text => text.split(' '));
    const decoded = v2.map(wordsToShare);
    const secret = Uint8Array.of(42);
    expect(decoded.map(shareToWords)).toEqual(v2);
    expect(decoded.map(s => shareToWordsV3(s, { secret, payloadKind: 'opaque' }))).toEqual(v3);
    expect(reconstructSecretStrict(decoded, 3)).toEqual(secret);
    expect(reconstructWordsV3(v3).secret).toEqual(secret);
  });

  it('rejects malformed metadata in strict recovery while retaining legacy recovery', () => {
    const bare = splitSecret(Uint8Array.of(42), 2, 3).map(({ id, data }) => ({ id, data })) as ShamirShare[];
    expect(() => reconstructSecretStrict(bare, 2)).toThrow(ShamirValidationError);
    expect(reconstructSecret(bare, 2)).toEqual(Uint8Array.of(42));
  });
});
