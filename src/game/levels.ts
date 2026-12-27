import { mountCbc } from "./level-cbc";
import { mountEcb } from "./level-ecb";
import { mountMitm } from "./level-mitm";
import { mountOracle } from "./level-oracle";
import type { LevelDef } from "./types";

export const LEVELS: LevelDef[] = [
  {
    id: "ecb-cut-paste",
    code: "ECB-01",
    title: "Profile Splice",
    attack: "ECB cut-and-paste",
    seconds: 240,
    briefing: (t) =>
      t.publicFormat
        ? `AuthSvc issues login tokens as <code>AES-128-ECB(email=&lt;you&gt;&amp;uid=10&amp;role=guest)</code>.
          It strips <code>&amp;</code> and <code>=</code> from your email. You can request a token for any email you like.
          <b>Forge a token that logs in with <code>role=admin</code>.</b>`
        : `AuthSvc issues login tokens as <code>AES-128-ECB(email=&lt;you&gt;&amp;uid=&lt;?&gt;&amp;role=guest)</code>.
          The uid is a number <b>of unknown length</b>. <code>&amp;</code> and <code>=</code> are stripped from your email.
          <b>Forge a token that logs in with <code>role=admin</code>.</b>`,
    hints: (t) => [
      `ECB encrypts every 16-byte block on its own. The same plaintext block always gives the same ciphertext block,
       and the server can't tell if you reorder or splice blocks between tokens.`,
      `Build a block that is exactly <code>admin</code> + valid PKCS#7 padding (<code>\\x0b</code> × 11).
       <code>email=</code> is 6 bytes, so put 10 filler characters before it. Type raw bytes as <code>\\x0b</code>.`,
      t.publicFormat
        ? `Request a second token where <code>role=</code> ends exactly on a block boundary (a 13-character email does it).
           Splice its first two blocks, then your admin block.`
        : `Grow your email one character at a time. When the token suddenly gains a block, the message length just hit a
           multiple of 16. Add 5 more characters (the length of <code>guest</code>) and <code>role=</code> ends on a block edge:
           splice every block but the last, then your admin block.`,
    ],
    lesson: `ECB leaks structure and has no integrity: blocks are independent, so an attacker who controls some of the
      plaintext can manufacture blocks and rearrange them. Use an AEAD mode (AES-GCM) instead.`,
    mount: mountEcb,
  },
  {
    id: "cbc-bitflip",
    code: "CBC-02",
    title: "Role Flip",
    attack: "CBC bit-flipping",
    seconds: 240,
    briefing: (t) =>
      `SessionSvc sets <code>sid = IV ‖ AES-128-CBC(uid=${t.publicFormat ? "1042" : "&lt;?&gt;"};user=&lt;name&gt;;role=guest;exp=1767225600)</code>.
      ${t.publicFormat ? "" : "The uid is a number <b>of unknown length</b>. "}It strips <code>;</code> and <code>=</code> from your name and there is <b>no MAC</b>.
      <b>Edit the ciphertext so it decrypts with <code>role=admin</code>.</b>`,
    hints: (t) => [
      `CBC decrypts as <code>P[i] = D(C[i]) ⊕ C[i−1]</code>. XOR a value into byte <i>j</i> of <code>C[i−1]</code> and
       byte <i>j</i> of <code>P[i]</code> changes by exactly that value. Block <code>P[i−1]</code> turns to garbage.`,
      t.publicFormat
        ? `Choose a name length that puts <code>;role=guest</code> fully inside one block. With a 2-character name,
           <code>;role=guest;exp=</code> is exactly <code>P1</code>, so <code>guest</code> is bytes 6–a of <code>P1</code>.`
        : `Find the uid's length first: lengthen your name until the cookie gains a block. Then pick a name length that
           puts all of <code>;role=guest</code> in one block (the block before it will turn to garbage, so <code>role=</code> must not touch it).`,
      `To change <code>P[i]</code>, edit <code>C[i−1]</code>: new byte = old byte ⊕ "guest"[k] ⊕ "admin"[k].
       In the XOR scratchpad: A = those 5 bytes (hex), B = <code>guest</code>, C = <code>admin</code>.`,
    ],
    lesson: `Encryption is not authentication. CBC is malleable: anyone can make predictable edits to the plaintext
      without the key. Use AES-GCM, or encrypt-then-MAC and verify the MAC before decrypting.`,
    mount: mountCbc,
  },
  {
    id: "padding-oracle",
    code: "PAD-03",
    title: "Oracle Defuse",
    attack: "CBC padding oracle",
    seconds: 480,
    briefing: (t) =>
      `You intercepted the device's encrypted disarm config: <code>IV ‖ C1 = AES-128-CBC("DEFUSE=${t.publicFormat ? "####" : "&lt;4–6 digits&gt;"}")</code>.
      The device answers a bad-padding message with <code>500 PADDING_ERROR</code> and anything else with
      <code>403</code>. That difference is an oracle. <b>Recover the code and disarm it.</b>
      ${t.sweepCost ? "<br>Elite: each sweep trips a rate limiter and costs time." : ""}`,
    hints: (t) => [
      `The device computes <code>P′ = D(C1) ⊕ IV′</code> and you choose <code>IV′</code>. Sweep byte f: the hit makes
       <code>P′[f] = 0x01</code>, so <code>D(C1)[f] = IV′[f] ⊕ 01</code>, and the real <code>P[f] = D(C1)[f] ⊕ IV[f]</code>.`,
      `Next, aim for <code>02 02</code>: set <code>IV′[f] = D(C1)[f] ⊕ 02</code>, then sweep byte e. Keep moving left.
       If a sweep shows two hits, change the byte to its left and sweep again: the true one survives.`,
      t.publicFormat
        ? `<code>DEFUSE=</code> is 7 bytes and the code is 4, so the block ends in five <code>05</code> padding bytes
           (bytes b–f). You don't need to recover those. Set <code>IV′[j] = IV[j] ⊕ 05 ⊕ 06</code> for j = b..f,
           sweep byte a, and work down to byte 7.`
        : `<code>P[f]</code> is the padding length <i>n</i>, so the code has <code>9 − n</code> digits and the last <i>n</i> bytes
           are all <i>n</i>. For padding <i>p</i>, set those tail bytes to <code>IV[j] ⊕ n ⊕ p</code> and work left down to byte 7.`,
    ],
    lesson: `One bit per query (padding valid or not) is enough to decrypt everything, about 128 queries per byte.
      Never reveal padding failures differently from other failures, and authenticate ciphertext before decrypting it.`,
    mount: mountOracle,
  },
  {
    id: "man-in-the-middle",
    code: "MITM-04",
    title: "Middle Man",
    attack: "man in the middle",
    seconds: 300,
    briefing: (t) =>
      `HQ and the device agree on a fresh key with <code>X25519</code> and lock everything with <code>AES-128-GCM</code>.
      Both are done right, and every message passes through you. HQ's order says <code>ORDER=HOLD;PASS=&lt;today's number&gt;</code>.
      <b>Make the device accept <code>ORDER=DISARM</code> with the right pass number.</b>
      ${t.checkChars ? `<br>Elite: both sides compare the <b>first ${t.checkChars} characters</b> of the other's key fingerprint and hang up if they differ.` : ""}`,
    hints: (t) => [
      `Nobody asks whose public key arrived. If HQ gets <b>your</b> public key, HQ makes a shared key with you, and so does the device.
       Pass on your own key in both directions.`,
      `Two sides, two shared keys. <code>your private key × HQ's public key</code> opens what HQ sends.
       <code>your private key × the device's public key</code> seals what the device will accept.`,
      t.checkChars
        ? `Two characters are only 256 possibilities. HQ expects the device's fingerprint, so search for a key that starts like the
           <b>device's</b> and give that one to HQ. Then search for one that starts like <b>HQ's</b> and give it to the device.
           When you mix, use the private key you gave to that side.`
        : `Open the order with the HQ key, change <code>HOLD</code> to <code>DISARM</code>, keep the pass number, and seal it with the device key.`,
    ],
    lesson: `Strong encryption with the wrong person is still the wrong person. A key exchange needs proof of who is on the other side:
      certificates and signatures on the web, or comparing the <b>whole</b> fingerprint in a chat app.`,
    noXor: true,
    mount: mountMitm,
  },
];
