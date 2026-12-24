(* IPv4 fragments that wait for the rest of their packet (see the interface).

   [Fragments] of mirage-tcpip puts them together. Its cache limits only the
   bytes of payload: a million fragments without any would fit, each with its
   header and its place in the cache. It keeps a view of the frame a fragment
   came in, which may be 64 KB for 8 bytes of payload. And it looks at the age
   of a packet only when one more fragment of it comes. So everything is
   counted, copied and timed here, and the cache's own limit is never reached. *)

open Lwt.Infix
module Cache = Fragments.Cache

let max_packets = 64
let max_held = 256 * 1024
let max_total = 1024 * 1024

(* What it takes to keep a fragment besides its payload, and the same for a
   packet, measured: the header, two allocations with their descriptions, the
   entries in the lists. *)
let overhead = 256

type t = {
  mutable cache : Cache.t;
  mutable held : int;
  dropped : string -> unit;
}

(* the caches with something in them *)
let holding : t list ref = ref []
let sum = ref 0
let total () = !sum
let held t = t.held
let packets t = Cache.size t.cache

(* [Fragments] warns of each packet it gives up, however many there are. [dropped]
   is told of them all, so that is left to whoever turns on its debug log. Not
   done when the program starts: its levels are set after that. *)
let quiet =
  lazy
    (List.iter (fun src ->
         if Logs.Src.name src = "ipv4-fragments" && Logs.Src.level src <> Some Logs.Debug then
           Logs.Src.set_level src (Some Logs.Error))
       (Logs.Src.list ()))

let create ~dropped =
  Lazy.force quiet;
  { cache = Cache.empty max_int; held = 0; dropped }

let weight = function
  | None -> 0
  | Some ((_, _, _, _, fragments) as v : Fragments.V.t) ->
      Fragments.V.weight v + (overhead * (1 + List.length fragments))

(* [t.cache] is about to be [cache], which differs in what it has for [key] *)
let set t key cache =
  let more = weight (Cache.find key cache) - weight (Cache.find key t.cache) in
  let was_empty = t.held = 0 in
  t.cache <- cache;
  t.held <- t.held + more;
  sum := !sum + more;
  if t.held = 0 then holding := List.filter (fun c -> c != t) !holding
  else if was_empty then holding := t :: !holding

let drop t key why =
  set t key (Cache.remove key t.cache);
  t.dropped why

let clear t =
  sum := !sum - t.held;
  t.held <- 0;
  t.cache <- Cache.empty max_int;
  holding := List.filter (fun c -> c != t) !holding

let clear_all () = List.iter clear !holding

let drop_oldest t why =
  let older key ((first, _, _, _, _) : Fragments.V.t) = function
    | Some (_, first') as oldest when Int64.compare first' first <= 0 -> oldest
    | _ -> Some (key, first)
  in
  Option.iter (fun (key, _) -> drop t key why) (Cache.fold older None t.cache)

(* The cache just added to may be over its limits, and all of them together *)
let rec keep_limits t =
  if Cache.size t.cache > max_packets || t.held > max_held then begin
    drop_oldest t "too many of them wait for the rest of their packets";
    keep_limits t
  end
  else if !sum > max_total then begin
    let most = List.fold_left (fun a b -> if b.held > a.held then b else a) t !holding in
    drop_oldest most "too many of them wait, from all neighbours together";
    keep_limits t
  end

let too_old ~now first = Int64.compare (Int64.sub now first) Fragments.max_duration >= 0
let late = "the rest of the packet has not come within 10 seconds"

let expire ~now =
  List.iter (fun t ->
      let old key ((first, _, _, _, _) : Fragments.V.t) l = if too_old ~now first then key :: l else l in
      List.iter (fun key -> drop t key late) (Cache.fold old [] t.cache))
    !holding

(* one timer for all, while anything waits *)
let watching = ref false

let rec watch () =
  Mirage_sleep.ns 1_000_000_000L >>= fun () ->
  expire ~now:(Mirage_mtime.elapsed_ns ());
  if !holding = [] then begin
    watching := false;
    Lwt.return_unit
  end
  else watch ()

let fragment t ~now ~accept packet =
  let header = (Cstruct.get_uint8 packet 0 land 0xf) * 4 and length = Cstruct.BE.get_uint16 packet 2 in
  let off = Cstruct.BE.get_uint16 packet 6 in
  let address at = Ipaddr.V4.of_int32 (Cstruct.BE.get_uint32 packet at) in
  let src = address 12 in
  if header < 20 || length > Cstruct.length packet then begin
    t.dropped "its length is wrong";
    Ok None
  end
  else if length <= header || length + ((off land 0x1fff) * 8) > 0xffff then begin
    (* Nothing is missing from a packet that a fragment without payload adds
       nothing to, and there is no longer packet than 65535 bytes *)
    t.dropped (if length <= header then "it has no payload" else "its packet would be too long");
    Ok None
  end
  else if not (accept src) then Ok None
  else begin
    (* bound: [length], a frame's, and [keep_limits] for all of them *)
    let copy = Cstruct.create_unsafe length in
    Cstruct.blit packet 0 copy 0 length;
    let key = (src, address 16, Cstruct.get_uint8 packet 9, Cstruct.BE.get_uint16 packet 4) in
    (match Cache.find key t.cache with
     | Some (first, _, _, _, _) when too_old ~now first -> drop t key late
     | _ -> ());
    let waited = Cache.mem key t.cache in
    let cache, result = Nat_packet.of_ipv4_packet t.cache ~now copy in
    set t key cache;
    (match result with
     | Ok None when waited && not (Cache.mem key cache) ->
         t.dropped "its packet has more than 16, or some that overlap"
     | _ -> ());
    if t.held > 0 then begin
      keep_limits t;
      if not !watching then begin
        watching := true;
        Lwt.async watch
      end
    end;
    result
  end

let input t ~now ~accept packet =
  if Cstruct.length packet >= 20 && Cstruct.BE.get_uint16 packet 6 land 0x3fff <> 0 then
    fragment t ~now ~accept packet
  else (* whole: the cache stays as it is *)
    snd (Nat_packet.of_ipv4_packet t.cache ~now packet)
