# NetCore: core networking utilities for stock POORIA 0.1.0.
# Built directly on stdlib Net, Binary, Strings, Collections, and Time.
use Net.
use Binary.
use Strings.
use Collections.
use Time.

function version() as Text
  return "0.1.0".
end

# Strict URL scheme allow-list matching libpoorianet security defaults.
function is_allowed_scheme(url as Text) as Bool
  let low as Text be Strings.lower(url).
  if Strings.starts_with(low, "http://") then return true. end
  if Strings.starts_with(low, "https://") then return true. end
  if Strings.starts_with(low, "ws://") then return true. end
  if Strings.starts_with(low, "wss://") then return true. end
  return false.
end

# Reject control chars / CRLF (guards against HTTP request smuggling & header injection).
function has_crlf(text as Text) as Bool
  if Strings.find(text, "\r") >= 0 then return true. end
  if Strings.find(text, "\n") >= 0 then return true. end
  return false.
end

# Safe relative filename validation (matches pn_ft_validate_name).
function is_safe_filename(name as Text) as Bool
  if name == "" or name == "." or name == ".." then return false. end
  if Strings.find(name, "..") >= 0 then return false. end
  if Strings.find(name, "/") >= 0 then return false. end
  if Strings.find(name, "\\") >= 0 then return false. end
  if Strings.find(name, ":") >= 0 then return false. end
  if has_crlf(name) then return false. end
  return true.
end

# Exponential backoff delay calculator (deterministic base; caller adds jitter when needed).
function backoff_delay_ms(try_num as Int, base_ms as Int, max_ms as Int) as Int
  let d as Int be base_ms.
  if d <= 0 then set d to 100. end
  let cap as Int be max_ms.
  if cap < d then set cap to d. end
  let i as Int be 0.
  while i < try_num and d < cap do
    set d to d * 2.
    set i to i + 1.
  end
  if d > cap then set d to cap. end
  return d.
end

# Wrap a byte payload in a PNET v1 binary frame with IEEE CRC-32 trailer.
# Matches src/pn_binary.c byte-for-byte:
#   [4B 'P','N','E','T'][1B ver=1][1B type][2B flags][4B len][payload][4B crc32]
function frame_encode(msg_type as Int, flags as Int, payload as List[Any]) as List[Any]
  let hdr as List[Any] be [80, 78, 69, 84, 1, msg_type].
  let fb as List[Any] be Binary.bin_encode_int(flags, 2, false, false).
  let lb as List[Any] be Binary.bin_encode_int(len(payload), 4, false, false).
  set hdr to Binary.bin_concat(hdr, fb).
  set hdr to Binary.bin_concat(hdr, lb).
  let body as List[Any] be Binary.bin_concat(hdr, payload).
  let crc as Int be Binary.bin_crc32(body).
  let cb as List[Any] be Binary.bin_encode_int(crc, 4, false, false).
  return Binary.bin_concat(body, cb).
end

# Blocking TCP loopback send/recv helper for quick local messaging.
function tcp_send_text(host as Text, port as Int, data as Text, timeout_ms as Int) as Map[Any, Any]
  let sock as Int be Net.tcp_connect(host, port, timeout_ms).
  if sock < 0 then
    return {"ok": false, "error": "connect failed"}.
  end
  let sent as Int be Net.tcp_send(sock, data).
  let reply as Text be Net.tcp_recv(sock, 4096, timeout_ms).
  Net.tcp_close(sock).
  return {"ok": true, "sent": sent, "reply": reply}.
end
