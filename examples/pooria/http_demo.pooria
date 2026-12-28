# POORIA 0.1.0 example: safe HTTP/HTTPS client wrapper.
use "../../lib/NetHTTP.por".

# Validates scheme allow-list and CRLF rejection locally (no network required).
let bad as Map[Any, Any] be NetHTTP.request("GET", "file:///etc/passwd", {}, "", 5000).
print("Blocked file:// scheme ok=" + to_text(bad["ok"]) + " error=" + to_text(bad["error"])).
