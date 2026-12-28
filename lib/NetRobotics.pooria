# NetRobotics: integration helpers for POORIA Robotics (telemetry frames, watchdog).
use Binary.
use JSON.
use Time.
use "NetCore.por".
use "NetDiscovery.por".

# Encode a UTF-8 JSON telemetry packet inside a CRC-32-protected PNET v1 binary frame.
function encode_telemetry(msg_type as Int, payload as Any) as List[Any]
  let text as Text be JSON.stringify(payload).
  let bytes as List[Any] be Binary.bin_str_bytes(text).
  return NetCore.frame_encode(msg_type, 0, bytes).
end

# Watchdog check: returns true if the controller has missed its heartbeat window.
function watchdog_expired(last_heartbeat_ms as Int, now_ms as Int, timeout_ms as Int) as Bool
  return (now_ms - last_heartbeat_ms) > timeout_ms.
end

function robot_beacon(robot_name as Text, port as Int, role as Text) as Text
  return NetDiscovery.encode_announce("_pooria-robot._udp", robot_name, port, 10000, role).
end
