# NetWeb: integration helpers for POORIA Web (security headers, JSON API, SSE).
use JSON.
use Collections.
use Strings.
use Conversion.

function default_security_headers() as Map[Any, Any]
  return {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin"
  }.
end

function json_response(status as Int, payload as Any) as Map[Any, Any]
  let hdrs as Map[Any, Any] be default_security_headers().
  set hdrs["Content-Type"] to "application/json; charset=utf-8".
  return {
    "status": status,
    "headers": hdrs,
    "body": JSON.stringify(payload)
  }.
end

function sse_chunk(event_name as Text, data as Text) as Text
  let out as Text be "".
  if event_name != "" then
    set out to "event: " + event_name + "\n".
  end
  return out + "data: " + data + "\n\n".
end

# Matches a route pattern like "/users/:id" against a path like "/users/42".
function match_route(pattern as Text, path as Text) as Map[Any, Any]
  let pp as List[Any] be Strings.split(pattern, "/").
  let sp as List[Any] be Strings.split(path, "/").
  if len(pp) != len(sp) then return {"matched": false, "params": {}}. end
  let params as Map[Any, Any] be {}.
  let i as Int be 0.
  while i < len(pp) do
    let seg as Text be Conversion.expect_text(pp[i]).
    let val as Text be Conversion.expect_text(sp[i]).
    if Strings.starts_with(seg, ":") then
      if val == "" then return {"matched": false, "params": {}}. end
      let key as Text be Strings.slice(seg, 1, Strings.length(seg)).
      set params[key] to val.
    else if seg != val then
      return {"matched": false, "params": {}}.
    end
    set i to i + 1.
  end
  return {"matched": true, "params": params}.
end
