# NetDiscovery: LAN service discovery beacon codec (pooria-disc-v1).
# Compatible with src/pn_discovery.c. For multicast/broadcast UDP socket
# operations, use libpoorianet or the poorianet CLI (stock por has TCP only).
use JSON.
use Collections.
use Conversion.

function encode_announce(service_type as Text, instance_name as Text, port as Int, ttl_ms as Int, meta as Text) as Text
  return JSON.stringify({
    "proto": "pooria-disc-v1",
    "kind": "announce",
    "service": service_type,
    "name": instance_name,
    "port": port,
    "ttl_ms": ttl_ms,
    "meta": meta
  }).
end

function encode_query(service_type as Text) as Text
  return JSON.stringify({
    "proto": "pooria-disc-v1",
    "kind": "query",
    "service": service_type
  }).
end

function parse_beacon(text as Text) as Map[Any, Any]
  if not JSON.valid(text) then
    return {"ok": false, "error": "invalid JSON"}.
  end
  let obj as Map[Any, Any] be Conversion.expect_map(JSON.parse(text)).
  if not Collections.has(obj, "proto") or Conversion.expect_text(obj["proto"]) != "pooria-disc-v1" then
    return {"ok": false, "error": "unsupported discovery protocol"}.
  end
  let inst_name as Text be "".
  if Collections.has(obj, "name") then
    set inst_name to Conversion.expect_text(obj["name"]).
  end
  let svc_port as Int be 0.
  if Collections.has(obj, "port") then
    set svc_port to Conversion.expect_int(obj["port"]).
  end
  return {
    "ok": true,
    "kind": obj["kind"],
    "service": obj["service"],
    "name": inst_name,
    "port": svc_port
  }.
end
