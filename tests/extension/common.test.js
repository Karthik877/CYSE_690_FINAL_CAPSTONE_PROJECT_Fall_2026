// Run with: node --test tests/extension/
const test = require("node:test");
const assert = require("node:assert/strict");
const { pairTurns, sanitizeUrl, buildRecord, PairTracker, cleanUserText } = require("../../extension/common.js");

const user = (text) => ({ role: "user", text });
const bot = (text) => ({ role: "assistant", text });

test("pairTurns joins each prompt with the replies that follow it", () => {
  const pairs = pairTurns([bot("welcome"), user(" hi  "), bot("hello"), bot("more"), user("bye"), user("")]);
  assert.deepEqual(pairs.map(({ prompt, response }) => ({ prompt, response })), [
    { prompt: "hi", response: "hello\n\nmore" },
    { prompt: "bye", response: "" },
  ]);
  assert.match(pairs[0].key, /^0:[0-9a-f]{8}$/);
});

test("sanitizeUrl drops query strings and fragments", () => {
  assert.equal(sanitizeUrl("https://chatgpt.com/c/123?token=abc#x"), "https://chatgpt.com/c/123");
  assert.equal(sanitizeUrl("not a url"), "");
});

test("buildRecord matches the dashboard's fields", () => {
  const r = buildRecord({ user: "J", site: "claude", href: "https://claude.ai/chat/1?q=1", pair: { prompt: "p", response: "r" }, now: 0 });
  assert.deepEqual(r, { user: "J", site: "claude", captured_at: "1970-01-01T00:00:00.000Z", page_url: "https://claude.ai/chat/1", prompt: "p", response: "r" });
});

// Feeds the tracker a sequence of [turns, busy, ms] steps and collects what it emits.
function run(steps, tracker = new PairTracker({ settleMs: 1000 })) {
  const out = [];
  for (const [turns, busy, now] of steps) out.push(...tracker.update(pairTurns(turns), busy, now));
  return out;
}

test("history already on the page is never sent", () => {
  const history = [user("old question"), bot("old answer"), user("older"), bot("reply")];
  assert.deepEqual(run([[history, false, 0], [history, false, 5000], [history, false, 60000]]), []);
});

test("a new exchange is sent once the reply stops streaming", () => {
  const steps = [
    [[], false, 0],
    [[user("new q")], false, 100],
    [[user("new q"), bot("Par")], true, 600],
    [[user("new q"), bot("Paris is")], true, 1100],
    [[user("new q"), bot("Paris is the capital.")], false, 1600],
    [[user("new q"), bot("Paris is the capital.")], false, 2000],
  ];
  assert.deepEqual(run(steps), []); // not settled yet
  const done = run([...steps, [[user("new q"), bot("Paris is the capital.")], false, 2700]]);
  assert.deepEqual(done, [{ prompt: "new q", response: "Paris is the capital." }]);
});

test("each exchange is sent only once", () => {
  const t = new PairTracker({ settleMs: 1000 });
  const turns = [user("q"), bot("a")];
  const out = run([[[user("q")], true, 0], [turns, true, 500], [turns, false, 2000], [turns, false, 9000]], t);
  assert.equal(out.length, 1);
});

test("an old chat whose answer renders a moment after its prompt is not sent", () => {
  // No stop button and the answer appears in one step: history, not a live reply.
  const steps = [
    [[user("old")], false, 0],
    [[user("old"), bot("whole old answer")], false, 300],
    [[user("old"), bot("whole old answer")], false, 10000],
  ];
  assert.deepEqual(run(steps), []);
});

test("only the last exchange can be new", () => {
  // Opening an old chat while its last reply is still empty must not send earlier exchanges.
  const steps = [
    [[user("a"), bot("1"), user("b")], true, 0],
    [[user("a"), bot("1"), user("b"), bot("2")], false, 3000],
    [[user("a"), bot("1"), user("b"), bot("2")], false, 4500],
  ];
  assert.deepEqual(run(steps), [{ prompt: "b", response: "2" }]);
});

test("an edited prompt is a new exchange", () => {
  const t = new PairTracker({ settleMs: 1000 });
  run([[[user("q")], true, 0], [[user("q"), bot("a")], false, 500], [[user("q"), bot("a")], false, 2000]], t);
  const out = run([[[user("q2")], true, 3000], [[user("q2"), bot("b")], false, 3500], [[user("q2"), bot("b")], false, 5000]], t);
  assert.deepEqual(out, [{ prompt: "q2", response: "b" }]);
});

test("cleanUserText drops Gemini's \"You said\" label and the repeated copy of the prompt", () => {
  assert.equal(cleanUserText("You said test prompt\n\ntest prompt"), "test prompt");
  assert.equal(
    cleanUserText("You said how do i do this: AKIAIOSFODNN7EXAMPLE\n\nhow do i do this: AKIAIOSFODNN7EXAMPLE"),
    "how do i do this: AKIAIOSFODNN7EXAMPLE");
  assert.equal(cleanUserText("You said AKIAIOSFODNN7EXAMPLE\n\nAKIAIOSFODNN7EXAMPLE"), "AKIAIOSFODNN7EXAMPLE");
});

test("cleanUserText removes the page's screen-reader labels", () => {
  assert.equal(cleanUserText("You said: hello there", ["You said:"]), "hello there");
  assert.equal(cleanUserText("Message from you\nwrite a haiku", ["Message from you"]), "write a haiku");
});

test("cleanUserText leaves ordinary prompts alone", () => {
  assert.equal(cleanUserText("You said the meeting was at 3. Is that right?"), "You said the meeting was at 3. Is that right?");
  assert.equal(cleanUserText("ha ha ha"), "ha ha ha");
  assert.equal(cleanUserText("line one\n\nline two"), "line one\n\nline two");
  assert.equal(cleanUserText("  spaced  "), "spaced");
});
