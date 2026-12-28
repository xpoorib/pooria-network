# NetAI: integration helpers for POORIA AI (SSE token streaming, RPC tool calls).
use Collections.
use Conversion.
use JSON.
use "NetHTTP.por".
use "NetRPC.por".

# Extract streamed text deltas from OpenAI-style SSE chunks.
function extract_sse_tokens(raw_sse as Text) as List[Any]
  let events as List[Any] be NetHTTP.parse_sse(raw_sse).
  let tokens as List[Any] be [].
  let i as Int be 0.
  while i < len(events) do
    let ev as Map[Any, Any] be Conversion.expect_map(events[i]).
    let data as Text be Conversion.expect_text(ev["data"]).
    if data != "" and data != "[DONE]" and JSON.valid(data) then
      let obj as Map[Any, Any] be Conversion.expect_map(JSON.parse(data)).
      if Collections.has(obj, "token") then
        Collections.push(tokens, obj["token"]).
      end
    end
    set i to i + 1.
  end
  return tokens.
end

function tool_call_rpc(id as Int, tool_name as Text, args as Any) as Text
  return NetRPC.build_request(id, "tools/" + tool_name, args).
end
