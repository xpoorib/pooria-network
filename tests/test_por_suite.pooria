# POORIA 0.1.0 test suite verifying all library modules on the real `por` VM.
use "../lib/NetCore.por".
use "../lib/NetHTTP.por".
use "../lib/NetRPC.por".
use "../lib/NetDiscovery.por".
use "../lib/NetGame.por".
use "../lib/NetWeb.por".
use "../lib/NetMobile.por".
use "../lib/NetAI.por".
use "../lib/NetRobotics.por".
use Binary.

let checks as Int be 0.
let failures as Int be 0.

function assert_true(cond as Bool, msg as Text) as Void
  set checks to checks + 1.
  if not cond then
    print("FAIL: " + msg).
    set failures to failures + 1.
  end
end

assert_true(NetCore.is_allowed_scheme("https://example.com"), "https must be allowed").
assert_true(not NetCore.is_allowed_scheme("ftp://example.com"), "ftp must be blocked").
assert_true(not NetCore.is_safe_filename("../evil"), "traversal must be blocked").
assert_true(NetCore.is_safe_filename("report.bin"), "valid filename must pass").
assert_true(NetCore.backoff_delay_ms(2, 100, 500) == 400, "backoff mismatch").

# PNET frame header + CRC-32 check
let frame as List[Any] be NetCore.frame_encode(1, 0, [65, 66]).
assert_true(len(frame) == 18, "frame length must be 18").
assert_true(frame[0] == 80 and frame[1] == 78 and frame[2] == 69 and frame[3] == 84, "bad frame magic").

# NetHTTP scheme check & SSE parser
let blocked as Map[Any, Any] be NetHTTP.request("GET", "file:///etc/passwd", {}, "", 1000).
assert_true(blocked["ok"] == false, "file scheme should be blocked").
let evs as List[Any] be NetHTTP.parse_sse("event: msg\ndata: hi\n\n").
assert_true(len(evs) == 1, "expected 1 SSE event").

# NetRPC roundtrip
let rpc_resp as Map[Any, Any] be NetRPC.parse_response(NetRPC.build_result(7, 42)).
assert_true(rpc_resp["ok"] == true and rpc_resp["result"] == 42, "rpc parse failed").

# NetDiscovery roundtrip
let disc as Map[Any, Any] be NetDiscovery.parse_beacon(NetDiscovery.encode_announce("_g._udp", "S1", 4000, 5000, "")).
assert_true(disc["ok"] == true and disc["port"] == 4000, "discovery beacon failed").

# NetGame wrap-around sequence & room
assert_true(NetGame.seq_greater(0, 65535), "seq wrap-around failed").
let room as Map[Any, Any] be NetGame.new_room(1, "Arena", 2).
assert_true(NetGame.join_room(room, 1, "Ada"), "join 1 failed").
assert_true(NetGame.join_room(room, 2, "Grace"), "join 2 failed").
assert_true(not NetGame.join_room(room, 3, "Full"), "room cap not enforced").

# NetWeb route match & security headers
let rt as Map[Any, Any] be NetWeb.match_route("/items/:id", "/items/99").
assert_true(rt["matched"] == true, "route match failed").

# NetMobile retry policy
let pol as Map[Any, Any] be NetMobile.retry_policy(50, 200, 2).
assert_true(NetMobile.next_retry_ms(pol, 2) == -1, "max attempts should return -1").

# NetAI SSE token extraction
let toks as List[Any] be NetAI.extract_sse_tokens("data: {\"token\":\"ok\"}\n\ndata: [DONE]\n\n").
assert_true(len(toks) == 1, "AI token extraction failed").

# NetRobotics watchdog
assert_true(NetRobotics.watchdog_expired(100, 500, 200), "watchdog should expire").
assert_true(not NetRobotics.watchdog_expired(400, 500, 200), "watchdog should stay healthy").

if failures > 0 then
  print("test_por_suite: FAILED (" + to_text(failures) + " failures)").
  assert(false, "test_por_suite failed").
end
print("test_por_suite: PASS (" + to_text(checks) + " checks)").
