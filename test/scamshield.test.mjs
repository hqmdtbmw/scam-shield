import test from "node:test";
import assert from "node:assert/strict";
import {
  analyseMessage,
  levelForScore,
  wasteTimeReplies,
  scamKinds,
  SCAM_TYPES,
  QUIZ_ITEMS,
  checkQuizAnswer,
} from "../scamshield.js";

test("a plain message from a friend scores low and looks ok", () => {
  const result = analyseMessage("Hi, the meeting moved to 3pm, see you in room 4.");
  assert.equal(result.level, "looks-ok");
  assert.equal(result.score, 0);
  assert.deepEqual(result.flags, []);
});

test("asking for an OTP is the strongest single flag", () => {
  const result = analyseMessage("Please send me your OTP so I can verify your account.");
  assert.equal(result.level, "likely-scam");
  const flag = result.flags.find((f) => f.id === "secrets");
  assert.ok(flag);
  assert.equal(flag.weight, 55);
});

test("a bank block message with a link and urgency is a likely scam", () => {
  const result = analyseMessage(
    "Dear customer, your account will be blocked in 24 hours. Click here to verify your BVN and PIN immediately: bit.ly/xyz123",
    { unknownSender: true },
  );
  assert.equal(result.level, "likely-scam");
  const ids = result.flags.map((f) => f.id);
  assert.ok(ids.includes("secrets"));
  assert.ok(ids.includes("urgency"));
  assert.ok(ids.includes("link"));
  assert.ok(ids.includes("unknown-sender"));
});

test("a prize message with a fee is a likely scam", () => {
  const result = analyseMessage("Congratulations! You have won N500,000. Send N5,000 processing fee to claim your prize.");
  assert.equal(result.level, "likely-scam");
  assert.ok(result.flags.some((f) => f.id === "prize"));
  assert.ok(result.flags.some((f) => f.id === "money"));
});

test("a single link on its own is only suspicious, not a verdict", () => {
  const result = analyseMessage("Here is the document you asked for: https://example.com/doc.pdf");
  assert.equal(result.level, "looks-ok");
  assert.equal(result.score, 10);
});

test("a threat of arrest is flagged", () => {
  const result = analyseMessage("Pay now or the police will arrest you tomorrow.");
  assert.ok(result.flags.some((f) => f.id === "threat"));
  assert.ok(result.score >= 25);
});

test("the lost phone trick from a new number is flagged", () => {
  const result = analyseMessage("Mum, I lost my phone, this is my new number. I need money urgently.");
  assert.ok(result.flags.some((f) => f.id === "family"));
  assert.ok(result.flags.some((f) => f.id === "money"));
});

test("moving the chat to Telegram is flagged", () => {
  const result = analyseMessage("Add me on Telegram so we can talk properly.");
  assert.ok(result.flags.some((f) => f.id === "contact-shift"));
});

test("unknown sender adds ten points", () => {
  const known = analyseMessage("Your parcel arrives tomorrow.");
  const unknown = analyseMessage("Your parcel arrives tomorrow.", { unknownSender: true });
  assert.equal(unknown.score - known.score, 10);
  assert.ok(unknown.flags.some((f) => f.id === "unknown-sender"));
});

test("the score never goes above 100", () => {
  const result = analyseMessage(
    "URGENT! Your account will be blocked! Send your OTP and PIN now! You won a prize! Police will arrest you! Click here https://x.co/1 and send bitcoin and gift cards! Download this app and add me on Telegram!",
    { unknownSender: true },
  );
  assert.equal(result.score, 100);
});

test("level thresholds are 25 and 55", () => {
  assert.equal(levelForScore(0), "looks-ok");
  assert.equal(levelForScore(24), "looks-ok");
  assert.equal(levelForScore(25), "suspicious");
  assert.equal(levelForScore(54), "suspicious");
  assert.equal(levelForScore(55), "likely-scam");
  assert.equal(levelForScore(100), "likely-scam");
});

test("a real OTP notification is not flagged", () => {
  const result = analyseMessage("Your OTP is 482913. Do not share it with anyone, including our staff.");
  assert.equal(result.score, 0);
  assert.equal(result.level, "looks-ok");
});

test("every level comes with advice", () => {
  const bad = analyseMessage("Send your OTP now or your account will be blocked!");
  assert.ok(bad.advice.length >= 2);
  const ok = analyseMessage("See you at 3pm.");
  assert.ok(ok.advice.length >= 2);
});

test("empty input scores zero", () => {
  const result = analyseMessage("");
  assert.equal(result.score, 0);
  assert.equal(result.level, "looks-ok");
});

test("every scam type has a name, how it works, an example and what to do", () => {
  assert.ok(SCAM_TYPES.length >= 6);
  for (const type of SCAM_TYPES) {
    assert.ok(type.id && type.name && type.how && type.example && type.doThis);
    assert.ok(type.example.length > 20);
  }
});

test("time waster replies exist for every scam type", () => {
  for (const kind of scamKinds()) {
    const replies = wasteTimeReplies(kind.id);
    assert.equal(replies.length, 3);
    for (const reply of replies) {
      assert.ok(!/send (me )?(money|₦|\$)/i.test(reply), `reply asks for money: ${reply}`);
      assert.ok(!/otp|pin|password/i.test(reply), `reply mentions a secret: ${reply}`);
    }
  }
});

test("an unknown kind falls back to the general replies", () => {
  assert.deepEqual(wasteTimeReplies("no-such-kind"), wasteTimeReplies("general"));
});

test("the quiz has a mix of scam and safe messages", () => {
  assert.equal(QUIZ_ITEMS.length, 8);
  assert.ok(QUIZ_ITEMS.some((item) => item.scam));
  assert.ok(QUIZ_ITEMS.some((item) => !item.scam));
  for (const item of QUIZ_ITEMS) {
    assert.ok(item.text && item.why);
  }
});

test("quiz answers are judged right", () => {
  const scamItem = QUIZ_ITEMS.find((item) => item.scam);
  const safeItem = QUIZ_ITEMS.find((item) => !item.scam);
  assert.equal(checkQuizAnswer(scamItem, true).correct, true);
  assert.equal(checkQuizAnswer(scamItem, false).correct, false);
  assert.equal(checkQuizAnswer(safeItem, false).correct, true);
  assert.equal(checkQuizAnswer(safeItem, true).correct, false);
});
