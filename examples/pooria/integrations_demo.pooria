# POORIA 0.1.0 example: ecosystem integration modules (Web, Game, Mobile, AI, Robotics).
use "../../lib/NetCore.por".
use "../../lib/NetHTTP.por".
use "../../lib/NetDiscovery.por".
use "../../lib/NetGame.por".
use "../../lib/NetWeb.por".
use "../../lib/NetMobile.por".
use "../../lib/NetAI.por".
use "../../lib/NetRobotics.por".

print("POORIA Network v" + NetCore.version()).

# POORIA Web
let rt as Map[Any, Any] be NetWeb.match_route("/users/:id", "/users/42").
print("Web route matched=" + to_text(rt["matched"])).
let api_resp as Map[Any, Any] be NetWeb.json_response(200, {"status": "ok"}).
print("Web response status=" + to_text(api_resp["status"])).

# POORIA Game
let room as Map[Any, Any] be NetGame.new_room(1, "LAN-Arena", 4).
NetGame.join_room(room, 10, "Ada").
print("Game room players=" + to_text(NetGame.player_count(room))).

# POORIA Mobile
let pol as Map[Any, Any] be NetMobile.retry_policy(100, 1000, 5).
print("Mobile retry[2]=" + to_text(NetMobile.next_retry_ms(pol, 2)) + "ms").

# POORIA AI (SSE token streaming)
let sse as Text be "data: {\"token\":\"Hello\"}\n\ndata: {\"token\":\" POORIA\"}\n\ndata: [DONE]\n\n".
let toks as List[Any] be NetAI.extract_sse_tokens(sse).
print("AI streamed tokens=" + to_text(len(toks))).

# POORIA Robotics (telemetry frame + LAN beacon)
let beacon as Text be NetRobotics.robot_beacon("Rover-1", 49000, "arm").
print("Robotics beacon=" + beacon).
let frame as List[Any] be NetRobotics.encode_telemetry(1, {"temp": 36.5}).
print("Robotics PNET frame bytes=" + to_text(len(frame))).
