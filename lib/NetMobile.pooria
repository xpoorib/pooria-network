# NetMobile: integration helpers for POORIA Mobile (retry policy, offline queue).
use Collections.
use Conversion.
use Time.
use "NetCore.por".

function retry_policy(base_ms as Int, max_ms as Int, max_attempts as Int) as Map[Any, Any]
  return {
    "base_ms": base_ms,
    "max_ms": max_ms,
    "max_attempts": max_attempts,
    "tls_verify_required": true
  }.
end

function next_retry_ms(policy as Map[Any, Any], try_num as Int) as Int
  let limit as Int be Conversion.expect_int(policy["max_attempts"]).
  if limit > 0 and try_num >= limit then return -1. end
  return NetCore.backoff_delay_ms(
    try_num,
    Conversion.expect_int(policy["base_ms"]),
    Conversion.expect_int(policy["max_ms"])
  ).
end

function queue_item(method as Text, url as Text, body as Text) as Map[Any, Any]
  return {
    "method": method,
    "url": url,
    "body": body,
    "attempts": 0,
    "queued_at_ms": Time.now()
  }.
end
