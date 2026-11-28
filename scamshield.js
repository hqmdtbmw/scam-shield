// scam-shield core: pure functions, no browser or network needed.
// Every function here is covered by the tests in test/scamshield.test.mjs.

// One rule: a list of phrases that point at it, how much it counts, and
// the plain-words reason we show the user when it matches.
const RULES = [
  {
    id: "secrets",
    label: "Asking for secret codes or details",
    detail:
      "Real banks and real companies never ask for your OTP, PIN, password, BVN or card details in a message. Anyone who does is either a scammer or has already been hacked.",
    weight: 55,
    patterns: [
      // Asking for the secret, not just mentioning it. A real OTP message
      // says "do not share it", it never asks you to send it back.
      /(send|share|give|tell|confirm|enter|provide|type|verify).{0,25}(otp|one[- ]time|verification code|pin|password|bvn|cvv|card)/i,
      /your (pin|password|bvn|cvv|card (details|number))/i,
      /code (to|for) (me|us|verify)/i,
    ],
  },
  {
    id: "urgency",
    label: "Trying to rush you",
    detail:
      "Scammers push you to act before you can think or check. A real deadline from a real company gives you time and a way to verify it.",
    weight: 15,
    patterns: [
      /\burgent/i,
      /act now/i,
      /immediately/i,
      /within 24 hours/i,
      /last chance/i,
      /account will be (closed|blocked|suspended)/i,
      /final warning/i,
      /do it now/i,
      /before it is too late/i,
    ],
  },
  {
    id: "money",
    label: "Asking you to send money",
    detail:
      "A stranger asking you to move money, buy gift cards or send crypto is the oldest trick there is. A real fee is paid through a real channel you can check.",
    weight: 20,
    patterns: [
      /send (me |us )?money/i,
      /need (money|₦|\$)/i,
      /send (n|₦|\$)?\d/i,
      /transfer (money|\d|₦|\$|n)/i,
      /gift ?card/i,
      /bitcoin/i,
      /crypto/i,
      /\busdt\b/i,
      /wire transfer/i,
      /western union/i,
      /pay (a|the|this) (fee|charge|tax|processing)/i,
      /processing fee/i,
      /delivery fee/i,
      /fee to (claim|release|unlock)/i,
      /send ₦/i,
      /send \$\d/i,
    ],
  },
  {
    id: "prize",
    label: "A prize or free money you did not expect",
    detail:
      "You cannot win a draw you never entered. Free money with a small fee to unlock it is never free money.",
    weight: 35,
    patterns: [
      /you (have )?won/i,
      /congratulations,? you/i,
      /claim your (prize|reward|gift|money)/i,
      /double your money/i,
      /guaranteed (profit|return|income)/i,
      /risk[- ]free investment/i,
      /you have been selected/i,
      /free (money|cash|gift)/i,
    ],
  },
  {
    id: "threat",
    label: "Threatening you",
    detail:
      "Threats of arrest, court or account closure are meant to scare you into obeying. Real authorities write to you properly and never demand payment in a chat message.",
    weight: 25,
    patterns: [
      /arrest(ed)?/i,
      /police/i,
      /legal action/i,
      /court (case|order)/i,
      /warrant/i,
      /efcc/i,
      /you will be (prosecuted|charged)/i,
    ],
  },
  {
    id: "impersonation",
    label: "Pretending to be a bank, delivery or government office",
    detail:
      "Scammers borrow the name of a bank, a courier or a government agency because it makes people obey. Check the real number or app yourself, never through the link in the message.",
    weight: 15,
    patterns: [
      /your bank/i,
      /central bank/i,
      /customs/i,
      /delivery/i,
      /parcel/i,
      /package (held|delayed|waiting)/i,
      /\bfirs\b/i,
      /\bnimc\b/i,
      /dear customer/i,
    ],
  },
  {
    id: "link",
    label: "A link to click",
    detail:
      "The link is usually where the trap is: a fake login page that steals your password, or a file that installs something nasty. Type the address yourself instead.",
    weight: 10,
    patterns: [
      /https?:\/\/\S+/i,
      /click (here|the link|this link)/i,
      /bit\.ly/i,
      /tinyurl/i,
      /shorturl/i,
    ],
  },
  {
    id: "contact-shift",
    label: "Trying to move you to another app",
    detail:
      "Moving the chat to WhatsApp, Telegram or a strange app takes you away from the protections of the platform you are on. That is usually the point.",
    weight: 10,
    patterns: [
      /whatsapp me/i,
      /telegram/i,
      /add me on/i,
      /download this app/i,
      /install this app/i,
      /chat me (on|via)/i,
    ],
  },
  {
    id: "family",
    label: "A family emergency from a new number",
    detail:
      "The lost-phone trick is aimed at parents: a new number, a child in trouble, money needed now. Call the real number you already have before sending anything.",
    weight: 12,
    patterns: [
      /i lost my phone/i,
      /this is my new number/i,
      /\bstranded\b/i,
      /mum,? (please|i need)/i,
      /dad,? (please|i need)/i,
      /mummy,? (please|i need)/i,
      /daddy,? (please|i need)/i,
    ],
  },
];

const UNKNOWN_SENDER_WEIGHT = 10;

export function levelForScore(score) {
  if (score >= 55) return "likely-scam";
  if (score >= 25) return "suspicious";
  return "looks-ok";
}

export const LEVEL_WORDS = {
  "likely-scam": "This looks like a scam",
  suspicious: "This looks suspicious",
  "looks-ok": "Nothing here screams scam",
};

export const LEVEL_ADVICE = {
  "likely-scam": [
    "Do not reply, do not click any link, do not send money or codes.",
    "Block the number and report the message in the app it came from.",
    "If you already sent money or a code, call your bank now and tell them what happened.",
  ],
  suspicious: [
    "Slow down. Do not click the link or send anything yet.",
    "Check it another way: open the real app or call the real number you already have.",
    "If the sender is someone you know, call them on their old number first.",
  ],
  "looks-ok": [
    "Nothing in the words sets off alarms, but that is not a guarantee.",
    "Still check the sender before you pay anything or share details.",
    "If it asks you to do something urgent later, check it again.",
  ],
};

// Read a message and score it. Returns { score, level, flags, advice }.
// flags is a list of { id, label, detail, weight } for every rule that matched.
export function analyseMessage(text, options = {}) {
  const input = String(text || "").trim();
  const flags = [];
  for (const rule of RULES) {
    if (rule.patterns.some((pattern) => pattern.test(input))) {
      flags.push({
        id: rule.id,
        label: rule.label,
        detail: rule.detail,
        weight: rule.weight,
      });
    }
  }
  let score = flags.reduce((total, flag) => total + flag.weight, 0);
  if (options.unknownSender) {
    score += UNKNOWN_SENDER_WEIGHT;
    flags.push({
      id: "unknown-sender",
      label: "From someone you do not know",
      detail:
        "A first message from a stranger deserves more caution than one from a contact you already trust.",
      weight: UNKNOWN_SENDER_WEIGHT,
    });
  }
  score = Math.min(100, score);
  const level = levelForScore(score);
  return { score, level, flags, advice: LEVEL_ADVICE[level] };
}

// The scams people actually meet, written the way they arrive.
export const SCAM_TYPES = [
  {
    id: "bank",
    name: "Bank account blocked",
    how: "A message says your account will be blocked unless you click a link and confirm your details. The link opens a copy of your bank's login page.",
    example:
      "Dear customer, your account will be blocked in 24 hours. Click here to verify your BVN and PIN immediately.",
    doThis:
      "Never use the link. Open your bank app yourself or call the number on your card.",
  },
  {
    id: "parcel",
    name: "Parcel held at customs",
    how: "A text says a parcel is waiting and you must pay a small clearance fee. The fee is small on purpose, so you pay without thinking.",
    example:
      "Your parcel is held at customs. Pay N2,500 clearance fee here to release it: bit.ly/xyz123",
    doThis:
      "Track the parcel with the courier you actually used. Customs never collects fees by text message link.",
  },
  {
    id: "prize",
    name: "You won a prize",
    how: "You won a car, cash or a phone in a draw you never entered. To claim it you pay a delivery fee, a tax or a processing charge first.",
    example:
      "Congratulations! You have won N500,000 in the MTN promo. Send N5,000 processing fee to claim your prize.",
    doThis:
      "Real prizes never ask you to pay to receive them. If you did not enter, you did not win.",
  },
  {
    id: "crypto",
    name: "Double your crypto",
    how: "Send a little crypto and get double back, or join a trading group with guaranteed daily profit. Early people are sometimes paid, with money from later people.",
    example:
      "Send 0.01 BTC and receive 0.02 BTC back in 30 minutes. Guaranteed profit, limited slots!",
    doThis:
      "Nobody doubles money for free. Guaranteed returns are the clearest sign of a fraud.",
  },
  {
    id: "job",
    name: "Job offer that asks you to pay",
    how: "A work-from-home job with high pay and no interview. Before you start you pay for training, a starter kit or a work ID.",
    example:
      "You are selected for a remote data entry job paying N350,000 monthly. Pay N15,000 for your training materials to begin.",
    doThis:
      "A real employer never charges you to start work. Check the company exists before you pay anything.",
  },
  {
    id: "romance",
    name: "Romance that needs money",
    how: "Someone you met online falls for you fast, then has an emergency: a sick mother, a stuck parcel, a flight to see you. The money is always urgent.",
    example:
      "My love, my mother is in hospital and I need N80,000 for her drugs. Please help me, you are the only one I trust.",
    doThis:
      "Never send money to someone you have not met in person. A video call that keeps getting refused is your answer.",
  },
  {
    id: "family",
    name: "Mum, I lost my phone",
    how: "A message from a new number claims to be your child, says they lost their phone, and needs money sent to a friend's account right now.",
    example:
      "Mum, I lost my phone, this is my new number. I need N25,000 urgently, please send it to this account, I will explain later.",
    doThis:
      "Call your child on the number you already have. Do not send money to a new number on the strength of one message.",
  },
  {
    id: "investment",
    name: "Investment group with screenshots",
    how: "A WhatsApp or Telegram group posts screenshots of big payouts every day and urges you to invest before the window closes. The screenshots are fake or staged.",
    example:
      "I invested N50,000 yesterday and got N150,000 today! Join now, slots are almost full, DM me for the account.",
    doThis:
      "Screenshots prove nothing. If the returns were real, they would not need your money to keep going.",
  },
];

// Replies that waste a scammer's time. The point is simple: every minute
// they spend on you is a minute they do not spend on someone's grandmother.
// Keep it polite, confused and slow. Never send money, codes or real details.
const TIME_WASTERS = {
  general: [
    "Sorry, I am a bit confused. Can you explain it again, slowly, from the start?",
    "Okay, but first, what is your full name and where is your office? I like to know who I am talking to.",
    "My phone battery is low and the network is bad here. Give me a few minutes, I will reply soon.",
  ],
  bank: [
    "Oh no, my account? Which account do you mean, I have a few. Can you tell me the last four digits so I know it is the right one?",
    "I am at the market now and my glasses are at home. Can you read the link out loud to me, letter by letter?",
    "Wait, before I click anything, what is the name of my branch? You should know it if you are my bank.",
  ],
  parcel: [
    "A parcel? I did not order anything this month. What is inside it, and who sent it?",
    "I am travelling and I will not be home for two weeks. Can you hold it until then?",
    "The link is not opening on my phone. Can you send it again, maybe in smaller pieces?",
  ],
  prize: [
    "I won? That is wonderful. Which draw was it, I do not remember entering any draw.",
    "Do I have to come and collect it, or will you bring it to my house? I live far away.",
    "Can you send me a letter about it first? My son says I should not trust messages about prizes.",
  ],
  crypto: [
    "I do not know much about this bitcoin. Is it like a coin I can hold in my hand?",
    "Before I send anything, can you explain how the doubling works? Where does the extra money come from?",
    "My nephew helps me with phone things and he is away until Friday. Can we do this on Friday?",
  ],
  job: [
    "The job sounds good. What exactly will I be doing every day, and who is my boss?",
    "Can I visit your office first? I like to see where I will work before I pay for anything.",
    "N15,000 is a lot for me. Can I pay it after my first salary instead?",
  ],
  romance: [
    "I am so worried about your mother. Which hospital is she in? Maybe I know a doctor there.",
    "Before I send anything, can we do a video call? I just want to see your face, I miss it.",
    "My bank app is not working today. Can you wait until tomorrow morning?",
  ],
  family: [
    "Is that really you? Say something only you would know, so I am sure it is you.",
    "I am confused, your voice sounds different. Can you call me so I can hear you?",
    "I will send it, but first tell me your grandmother's name, I want to be sure.",
  ],
  investment: [
    "Those screenshots look good, but how does the money grow so fast? What is the business behind it?",
    "Can I start with a very small amount first, like N1,000, and watch it for a week?",
    "My friend lost money in something like this before. How is yours different?",
  ],
};

export function wasteTimeReplies(kind = "general") {
  const replies = TIME_WASTERS[kind] || TIME_WASTERS.general;
  return replies.slice();
}

export function scamKinds() {
  return SCAM_TYPES.map((type) => ({ id: type.id, name: type.name }));
}

// Practice: guess scam or not. Items mix real scam patterns with ordinary
// messages so the practice feels like a real inbox.
export const QUIZ_ITEMS = [
  {
    text: "Dear customer, your ATM card has been blocked. Click here to reactivate it now or lose access today.",
    scam: true,
    why: "Urgency plus a link plus a threat. A bank never unblocks a card through a link in a text.",
  },
  {
    text: "Hi, this is Ada from the office. The meeting moved to 3pm, see you in room 4.",
    scam: false,
    why: "Nothing is asked of you: no money, no link, no code, no rush. Just information from someone you know.",
  },
  {
    text: "You have won a brand new iPhone in our giveaway! Pay N3,000 delivery fee to claim it.",
    scam: true,
    why: "A prize you never entered, plus a fee to claim it. Real prizes never work like that.",
  },
  {
    text: "Your electricity bill for November is N8,450. Pay before the 5th to avoid disconnection. Pay via your bank app or USSD.",
    scam: false,
    why: "A normal bill with a normal way to pay, and no link or secret code. Still worth checking against your real bill, but nothing here is a red flag.",
  },
  {
    text: "Mum, I lost my phone, this is my new number. Please send N20,000 to this account urgently, I will explain later.",
    scam: true,
    why: "A new number, a lost phone and urgent money. Call your child on the old number before sending anything.",
  },
  {
    text: "Your OTP is 482913. Do not share it with anyone, including our staff.",
    scam: false,
    why: "This is what a real OTP message looks like: it tells you not to share it. The scam version asks you to send the code back.",
  },
  {
    text: "Send 0.05 BTC now and get 0.1 BTC back in one hour. Guaranteed, limited slots!",
    scam: true,
    why: "Guaranteed doubling is impossible. The first few people get paid with the money of the people who come after.",
  },
  {
    text: "Your parcel arrives tomorrow between 9am and 12pm. Track it here: dhl.com/track/78451209",
    scam: false,
    why: "It names a real courier, links to the courier's own site, and asks nothing of you.",
  },
];

export function checkQuizAnswer(item, saidScam) {
  const correct = item.scam === saidScam;
  return { correct, why: item.why };
}
