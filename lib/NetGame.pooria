# NetGame: POORIA Game multiplayer primitives (mirrors include/pn_multiplayer.h).
# For high-frequency UDP networking inside raylib/Box2D loops, link libpoorianet.a.
use Collections.
use Conversion.

# RFC 1982 wrap-around-safe 16-bit sequence comparison.
function seq_greater(s1 as Int, s2 as Int) as Bool
  let a as Int be s1 % 65536.
  let b as Int be s2 % 65536.
  if a > b and (a - b) <= 32768 then return true. end
  if a < b and (b - a) > 32768 then return true. end
  return false.
end

function new_room(room_id as Int, name as Text, max_players as Int) as Map[Any, Any]
  return {
    "room_id": room_id,
    "name": name,
    "max_players": max_players,
    "tick": 0,
    "players": []
  }.
end

function join_room(room as Map[Any, Any], player_id as Int, name as Text) as Bool
  let players as List[Any] be Conversion.expect_list(room["players"]).
  let cap as Int be Conversion.expect_int(room["max_players"]).
  if len(players) >= cap then return false. end
  Collections.push(players, {"id": player_id, "name": name, "x": 0.0, "y": 0.0}).
  set room["players"] to players.
  return true.
end

function player_count(room as Map[Any, Any]) as Int
  return len(Conversion.expect_list(room["players"])).
end
