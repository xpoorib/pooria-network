# NetHTTP: safe HTTP/HTTPS client helpers for stock POORIA 0.1.0.
use HTTP.
use JSON.
use Strings.
use Collections.
use Conversion.
use Time.
use "NetCore.por".

function request(method as Text, url as Text, headers as Map[Any, Any], body as Text, timeout_ms as Int) as Map[Any, Any]
  if not NetCore.is_allowed_scheme(url) then
    return {"ok": false, "status": 0, "error": "disallowed URL scheme", "body": "", "headers": {}}.
  end
  if NetCore.has_crlf(method) or NetCore.has_crlf(url) then
    return {"ok": false, "status": 0, "error": "CRLF rejected in request", "body": "", "headers": {}}.
  end
  let t0 as Int be Time.now().
  let eff_timeout as Int be timeout_ms.
  if eff_timeout <= 0 then set eff_timeout to 15000. end
  let resp as Map[Any, Any] be HTTP.http_request(method, url, headers, body, eff_timeout).
  let elapsed as Int be Time.now() - t0.
  let st as Int be Conversion.expect_int(resp["status"]).
  return {
    "ok": st >= 200 and st < 300,
    "status": st,
    "body": resp["body"],
    "headers": resp["headers"],
    "elapsed_ms": elapsed
  }.
end

function get_json(url as Text, timeout_ms as Int) as Map[Any, Any]
  let r as Map[Any, Any] be request("GET", url, {"Accept": "application/json"}, "", timeout_ms).
  if not Conversion.expect_bool(r["ok"]) then return r. end
  let body as Text be Conversion.expect_text(r["body"]).
  if not JSON.valid(body) then
    return {"ok": false, "status": r["status"], "error": "invalid JSON response", "data": ""}.
  end
  return {"ok": true, "status": r["status"], "data": JSON.parse(body), "elapsed_ms": r["elapsed_ms"]}.
end

function post_json(url as Text, payload as Any, timeout_ms as Int) as Map[Any, Any]
  let body as Text be JSON.stringify(payload).
  let hdrs as Map[Any, Any] be {"Content-Type": "application/json", "Accept": "application/json"}.
  let r as Map[Any, Any] be request("POST", url, hdrs, body, timeout_ms).
  return r.
end

# Retry helper for transient 429 / 5xx responses using exponential backoff.
function is_retryable_status(status as Int) as Bool
  if status == 429 then return true. end
  if status >= 500 and status <= 504 then return true. end
  return false.
end

# Parse a Server-Sent Events (SSE) payload into a list of event maps.
function parse_sse(raw as Text) as List[Any]
  let events as List[Any] be [].
  let lines as List[Any] be Strings.split(raw, "\n").
  let cur_event as Text be "".
  let cur_id as Text be "".
  let cur_data as List[Any] be [].
  let i as Int be 0.
  while i < len(lines) do
    let line as Text be Strings.replace(Conversion.expect_text(lines[i]), "\r", "").
    if line == "" then
      if len(cur_data) > 0 or cur_event != "" then
        Collections.push(events, {
          "event": cur_event,
          "id": cur_id,
          "data": Strings.join(cur_data, "\n")
        }).
      end
      set cur_event to "".
      set cur_id to "".
      set cur_data to [].
    else if Strings.starts_with(line, "event:") then
      set cur_event to Strings.trim(Strings.slice(line, 6, Strings.length(line))).
    else if Strings.starts_with(line, "id:") then
      set cur_id to Strings.trim(Strings.slice(line, 3, Strings.length(line))).
    else if Strings.starts_with(line, "data:") then
      let val as Text be Strings.slice(line, 5, Strings.length(line)).
      if Strings.starts_with(val, " ") then
        set val to Strings.slice(val, 1, Strings.length(val)).
      end
      Collections.push(cur_data, val).
    end
    set i to i + 1.
  end
  if len(cur_data) > 0 or cur_event != "" then
    Collections.push(events, {
      "event": cur_event,
      "id": cur_id,
      "data": Strings.join(cur_data, "\n")
    }).
  end
  return events.
end
