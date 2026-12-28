# POORIA 0.1.0 example: JSON-RPC 2.0 request/response helpers.
use "../../lib/NetRPC.por".

let req as Text be NetRPC.build_request(1, "math.add", {"a": 19, "b": 23}).
print("RPC request: " + req).

let resp_text as Text be NetRPC.build_result(1, 42).
let parsed as Map[Any, Any] be NetRPC.parse_response(resp_text).
print("RPC ok=" + to_text(parsed["ok"]) + " result=" + to_text(parsed["result"])).
