# Eve Is Listening

Ana and Ben want to talk in private, and Eve hears every word. **First you learn what keeps her out. Then you play Eve.**

![Ana and Ben talk through two tin cans on a string. Eve has tied a third can to it. She reads the open message, but hears only noise when it is locked](docs/telephone.gif)

## Learn: six short lessons

| Lesson | What you do |
|---|---|
| Shared key | Change one byte of a locked message, and see it refused |
| Key pair | Find out which key opens the box |
| Key swap | Agree on a secret while Eve listens, then let her try to break it |
| Signature | Change a signed message, or sign it as somebody else |
| Certificate | Be the browser: trust or refuse five certificates |
| HTTPS | Step through a connection while Eve tries three tricks |

## Attack: four levels

Each system uses real encryption, and each one uses it wrong.

![Level 4: every key that two sides send each other passes through you](docs/level-4.jpg)

| Level | The mistake | Your attack |
|---|---|---|
| ECB-01 | Equal blocks look equal | Cut and paste blocks until you are admin |
| CBC-02 | Nobody checks for changes | Flip bits so that `guest` becomes `admin` |
| PAD-03 | The server says when the padding is wrong | Read a secret code without the key |
| MITM-04 | Nobody checks whose key arrived | Sit between two sides and change the order |

**Recruit** has a coach and no clock. **Operator** has a clock. **Elite** also takes your previews away.

## Run it

You need [Node.js](https://nodejs.org) 22 or newer.

```
npm ci
npm run dev
```

`npm test` runs the checks, and `npm run build` makes one web page that needs no server.

## Good to know

- **The encryption is real**, also on the string. AES, SHA-2, X25519 and Ed25519 are written from scratch here, and the tests compare them with the ones in Node.js.
- **It's for learning.** Never protect real secrets with this code. It hasn't been reviewed, and it isn't safe against timing attacks.
- **It stays on your computer.** No account and no tracking. Your progress is saved in your own browser.

## Thanks

- The idea of teaching encryption by letting people touch it was inspired by [Well-Kept Secrets](https://well-kept-secrets.vercel.app/). No code, text or picture comes from there.
- The font is [JetBrains Mono](https://github.com/JetBrains/JetBrainsMono), under the [Open Font License](public/jetbrains-mono-OFL.txt).
- An AI model helped to build this project and to write the texts.

The code is under the [MIT License](LICENSE).
