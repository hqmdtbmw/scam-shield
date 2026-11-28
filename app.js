// scam-shield UI wiring. The thinking lives in scamshield.js, this file
// just connects it to the page.

import {
  analyseMessage,
  LEVEL_WORDS,
  SCAM_TYPES,
  wasteTimeReplies,
  scamKinds,
  QUIZ_ITEMS,
  checkQuizAnswer,
} from "./scamshield.js";

function el(id) {
  return document.getElementById(id);
}

function escapeHtml(text) {
  return String(text)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

// ---- Check a message ----

function renderResult(result) {
  const box = el("result");
  const tone = result.level === "likely-scam" ? "bad" : result.level === "suspicious" ? "warn" : "good";
  const flagsHtml =
    result.flags.length === 0
      ? "<p class=\"muted\">No red flags in the words themselves. That is a good sign, but it is not proof. A message can be clean and still come from a fake account.</p>"
      : "<ul class=\"flags\">" +
        result.flags
          .map(
            (flag) =>
              `<li><strong>${escapeHtml(flag.label)}</strong><span class="weight">+${flag.weight}</span><p>${escapeHtml(flag.detail)}</p></li>`,
          )
          .join("") +
        "</ul>";
  const adviceHtml =
    "<ul class=\"advice\">" + result.advice.map((line) => `<li>${escapeHtml(line)}</li>`).join("") + "</ul>";
  box.innerHTML =
    `<div class="verdict tone-${tone}"><div class="score"><span class="score-number">${result.score}</span><span class="score-label">risk score out of 100</span></div>` +
    `<div><h3>${LEVEL_WORDS[result.level]}</h3><p class="muted">This is a guide, not a guarantee. Read the flags below and decide for yourself.</p></div></div>` +
    `<h3>Why it scored ${result.score}</h3>${flagsHtml}<h3>What to do now</h3>${adviceHtml}`;
  box.hidden = false;
  box.scrollIntoView({ behavior: "smooth", block: "nearest" });
}

function checkMessage() {
  const text = el("message").value;
  if (!text.trim()) {
    el("message").focus();
    return;
  }
  const result = analyseMessage(text, { unknownSender: el("unknown-sender").checked });
  renderResult(result);
}

el("check-button").addEventListener("click", checkMessage);
el("clear-button").addEventListener("click", () => {
  el("message").value = "";
  el("result").hidden = true;
  el("message").focus();
});
el("try-example").addEventListener("click", () => {
  el("message").value =
    "Dear customer, your account will be blocked in 24 hours. Click here to verify your BVN and PIN immediately: bit.ly/xyz123";
  el("unknown-sender").checked = true;
  checkMessage();
});

// ---- Common scams ----

el("scam-list").innerHTML = SCAM_TYPES.map(
  (type) =>
    `<article class="scam-card"><h3>${escapeHtml(type.name)}</h3>` +
    `<p>${escapeHtml(type.how)}</p>` +
    `<blockquote>${escapeHtml(type.example)}</blockquote>` +
    `<p><strong>What to do:</strong> ${escapeHtml(type.doThis)}</p></article>`,
).join("");

// ---- Waste their time ----

const kindSelect = el("waster-kind");
for (const kind of scamKinds()) {
  const option = document.createElement("option");
  option.value = kind.id;
  option.textContent = kind.name;
  kindSelect.appendChild(option);
}
const generalOption = document.createElement("option");
generalOption.value = "general";
generalOption.textContent = "Not sure / something else";
kindSelect.appendChild(generalOption);

function renderReplies() {
  const replies = wasteTimeReplies(kindSelect.value);
  el("waster-replies").innerHTML = replies
    .map(
      (reply, i) =>
        `<li><p>${escapeHtml(reply)}</p><button type="button" class="copy-reply" data-index="${i}">Copy this one</button></li>`,
    )
    .join("");
  el("waster-replies").querySelectorAll(".copy-reply").forEach((button) => {
    button.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(replies[Number(button.dataset.index)]);
        button.textContent = "Copied";
        setTimeout(() => {
          button.textContent = "Copy this one";
        }, 1500);
      } catch {
        button.textContent = "Copy failed, select the text instead";
      }
    });
  });
}

el("waster-button").addEventListener("click", renderReplies);
renderReplies();

// ---- Practice ----

let quizIndex = 0;
let quizScore = 0;
let quizAnswered = 0;

function renderQuiz() {
  const item = QUIZ_ITEMS[quizIndex];
  el("quiz-message").textContent = item.text;
  el("quiz-feedback").hidden = true;
  el("quiz-next").hidden = true;
  el("quiz-scam").disabled = false;
  el("quiz-ok").disabled = false;
  el("quiz-count").textContent = `Message ${quizIndex + 1} of ${QUIZ_ITEMS.length}`;
  el("quiz-score").textContent = `Right so far: ${quizScore} out of ${quizAnswered}`;
}

function answerQuiz(saidScam) {
  const item = QUIZ_ITEMS[quizIndex];
  const { correct, why } = checkQuizAnswer(item, saidScam);
  quizAnswered += 1;
  if (correct) quizScore += 1;
  const feedback = el("quiz-feedback");
  feedback.hidden = false;
  feedback.className = correct ? "quiz-feedback good" : "quiz-feedback bad";
  feedback.innerHTML = `<strong>${correct ? "Right." : "Not quite."} This one is ${item.scam ? "a scam" : "not a scam"}.</strong><p>${escapeHtml(why)}</p>`;
  el("quiz-scam").disabled = true;
  el("quiz-ok").disabled = true;
  el("quiz-next").hidden = false;
  el("quiz-score").textContent = `Right so far: ${quizScore} out of ${quizAnswered}`;
}

el("quiz-scam").addEventListener("click", () => answerQuiz(true));
el("quiz-ok").addEventListener("click", () => answerQuiz(false));
el("quiz-next").addEventListener("click", () => {
  quizIndex = (quizIndex + 1) % QUIZ_ITEMS.length;
  renderQuiz();
});
renderQuiz();
