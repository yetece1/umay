import assert from "node:assert/strict";
import test from "node:test";
import { Session, Unreachable } from "../src/lib/session.ts";

function fakePort() {
  const p = { sent: [], disconnected: false, msg: [], dis: [] };
  p.postMessage = (m) => p.sent.push(m);
  p.disconnect = () => { p.disconnected = true; };
  p.onMessage = { addListener: (f) => p.msg.push(f) };
  p.onDisconnect = { addListener: (f) => p.dis.push(f) };
  return p;
}

test("session_returns_reply", async () => {
  const p = fakePort();
  const s = new Session(p);
  const r = s.call({ type: "challenge" });
  assert.deepEqual(p.sent, [{ type: "challenge" }]);
  p.msg[0]({ type: "pair_code", code: "42" });
  assert.deepEqual(await r, { type: "pair_code", code: "42" });
  s.close();
});

test("session_one_call_at_a_time", async () => {
  const p = fakePort();
  const s = new Session(p);
  const first = s.call({ type: "challenge" });
  await assert.rejects(s.call({ type: "challenge" }));
  p.msg[0]({ type: "copied", clear_secs: 1 });
  await first;
  s.close();
});

test("session_times_out", async () => {
  const p = fakePort();
  const s = new Session(p, 50);
  await assert.rejects(s.call({ type: "challenge" }), Unreachable);
  assert.equal(p.disconnected, true);
});

test("session_ends_on_disconnect", async () => {
  const p = fakePort();
  const s = new Session(p);
  const r = s.call({ type: "challenge" });
  p.dis[0]();
  await assert.rejects(r, Unreachable);
  await assert.rejects(s.call({ type: "challenge" }), Unreachable);
});

test("session_unparseable_reply", async () => {
  const p = fakePort();
  const s = new Session(p);
  const r = s.call({ type: "challenge" });
  p.msg[0]({ type: "bogus" });
  await assert.rejects(r, Unreachable);
  assert.equal(p.disconnected, true);
});
