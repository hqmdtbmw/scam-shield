# Scam Shield

Paste a suspicious message. See the red flags. Know what to do next.

My mum nearly fell for one of those "your account will be blocked" texts, and she is not careless, she just had no quick way to check it. So I built this. Paste the message exactly as it arrived and it scores it, tells you which red flags it found and why each one matters, and what to do now. It also shows you the scams people actually meet, gives you replies that waste a scammer's time, and lets you practice spotting them.

Everything runs in your browser. Nothing you paste is uploaded anywhere.

## What it does

1. **Check a message.** Paste a text, WhatsApp message or email. You get a risk score out of 100 and a verdict: this looks like a scam, this looks suspicious, or nothing here screams scam. Under it, every red flag is explained in plain words, like why asking for your OTP is the strongest sign there is. Tick "I do not know the sender" if it is a first message from a stranger, it counts against the message.
2. **Learn the scams.** Eight of the ones doing the rounds: the blocked bank account, the parcel held at customs, the prize you never entered, the crypto doubling, the job that asks you to pay, the online romance that needs money, the "Mum, I lost my phone" trick, and the investment group full of payout screenshots. Each one shows how it works, a real example message, and what to do.
3. **Waste their time.** Pick the kind of scam and get three slow, confused replies you can copy and send back. Every minute a scammer spends on you is a minute they do not spend on someone's grandmother. Never send money, codes or real details, and stop the moment they get angry or threatening.
4. **Practice.** Eight messages from a normal inbox, some scams, some fine. Guess each one and it tells you why.

## How the score works

The check looks for nine things: asking for secret codes or details, trying to rush you, asking you to send money, a prize you did not expect, threats, pretending to be a bank or a courier, a link to click, trying to move you to another app, and a family emergency from a new number. Asking for an OTP, PIN or password on its own is enough to call it a scam, because no real company ever asks for those in a message. A message that only mentions a link scores low, because links on their own are normal.

The score is a guide, not a guarantee. A clean score does not mean a message is safe, and a high score does not prove it is a scam. When in doubt, check through a channel you trust, not through the message itself.

## Run it

No build step, no API key, no account. Serve the folder with any static server:

```bash
python3 -m http.server 8000
```

Then open http://localhost:8000. Or drop the folder on GitHub Pages, Netlify or Vercel. It is plain HTML, CSS and JavaScript.

## Try it

- "Dear customer, your account will be blocked in 24 hours. Click here to verify your BVN and PIN immediately." That scores 100. It is a scam.
- "Congratulations! You have won N500,000. Send N5,000 processing fee to claim your prize." That is a scam too.
- "Your OTP is 482913. Do not share it with anyone, including our staff." That scores 0. It is what a real OTP message looks like, it tells you not to share it.
- "Hi, the meeting moved to 3pm, see you in room 4." Nothing wrong with that one.

## Tests

```bash
npm test
```

The tests cover the scoring: each red flag on its own, the score cap, the level thresholds, the difference between asking for an OTP and receiving one, the scam library, the time waster replies, and the practice quiz. They run with plain Node, no dependencies.

## What it can't do yet

- It reads the words, not the sender. A message can be clean and still come from a fake account, so check the number too.
- It only knows English patterns for now. Scams in other languages, or in Pidgin, will score lower than they should.
- It cannot check a link or a phone number against a real blocklist yet. That is the next thing to add.

## License

MIT. See [LICENSE](LICENSE).
