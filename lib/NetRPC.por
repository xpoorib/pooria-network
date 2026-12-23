# NetRPC: JSON-RPC 2.0 request/response helpers for POORIA 0.1.0.
use JSON.
use Collections.
use Conversion.

function build_request(id as Int, method as Text, params as Any) as Text
  return JSON.stringify({
    "jsonrpc": "2.0",
    "method": method,
    "params": params,
    "id": id
  }).
end

function build_notification(method as Text, params as Any) as Text
  return JSON.stringify({
    "jsonrpc": "2.0",
    "method": method,
    "params": params
  }).
end

function build_result(id as Int, result as Any) as Text
  return JSON.stringify({
    "jsonrpc": "2.0",
    "result": result,
    "id": id
  }).
end

function build_error(id as Int, code as Int, message as Text) as Text
  return JSON.stringify({
    "jsonrpc": "2.0",
    "error": {"code": code, "message": message},
    "id": id
  }).
end

function parse_response(text as Text) as Map[Any, Any]
  if not JSON.valid(text) then
    return {"ok": false, "code": -32700, "message": "parse error", "result": ""}.
  end
  let obj as Map[Any, Any] be Conversion.expect_map(JSON.parse(text)).
  if Collections.has(obj, "error") then
    let e as Map[Any, Any] be Conversion.expect_map(obj["error"]).
    return {"ok": false, "code": e["code"], "message": e["message"], "result": ""}.
  end
  if Collections.has(obj, "result") then
    return {"ok": true, "code": 0, "message": "", "result": obj["result"]}.
  end
  return {"ok": false, "code": -32600, "message": "invalid response", "result": ""}.
end
