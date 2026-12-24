(* shared-memory-ring as the firewall builds it (patches/): masked index
   arithmetic across 2^32, notification checks, and requests taken without
   re-arming the event. *)

module F = Ring.Rpc.Front
module B = Ring.Rpc.Back

let failures = ref 0
let check name ok =
  Printf.printf "%s %s\n%!" (if ok then "PASS" else "FAIL") name;
  if not ok then incr failures

(* the shared header: req_prod, req_event, rsp_prod, rsp_event *)
let get buf off = Int32.to_int (Cstruct.LE.get_uint32 buf off) land 0xffff_ffff
let put buf off v = Cstruct.LE.set_uint32 buf off (Int32.of_int v)

(* Both ends' private counters start at 0; to test the wrap they are moved
   to just below 2^32 together with the shared indices. The records are
   abstract, so this pokes their first two fields (Front: req_prod_pvt,
   rsp_cons; Back: rsp_prod_pvt, req_cons). *)
let poke t i v = Obj.set_field (Obj.repr t) i (Obj.repr (v : int))

let make start =
  let buf = Cstruct.create 4096 in
  let sring = Ring.Rpc.of_buf ~buf ~idx_size:8 ~name:"test" in
  let f = F.init ~sring and b = B.init ~sring in
  poke f 0 start; poke f 1 start; poke b 0 start; poke b 1 start;
  put buf 0 start; put buf 8 start; put buf 4 ((start + 1) land 0xffff_ffff);
  put buf 12 ((start + 1) land 0xffff_ffff);
  buf, f, b

let request f k =
  let id = F.next_req_id f in
  Cstruct.LE.set_uint64 (F.slot f id) 0 (Int64.of_int k)

(* A backend that takes over a ring in use, its frontend having stayed connected:
   of ten requests the last backend has answered six. It takes the other four, and
   answers where that one stopped. *)
let taken_over start =
  let at n = (start + n) land 0xffff_ffff in
  let buf = Cstruct.create 4096 in
  let sring = Ring.Rpc.of_buf ~buf ~idx_size:8 ~name:"test" in
  put buf 0 (at 10);
  put buf 8 (at 6);
  let b = B.init ~sring in
  let count () =
    let n = ref 0 in
    (try B.ack_requests b (fun _ -> incr n) with Ring.Ring_overflow _ -> n := -1);
    !n in
  let left = count () in
  let first = B.next_res_id b in
  ignore (B.push_responses_and_check_notify b);
  let answered = get buf 8 in
  put buf 0 (at 13);
  let next = count () in
  check
    (Printf.sprintf "a ring in use, from %d: the next backend takes the %d requests left, answers in slot %d, and takes the next %d"
       start left first next)
    (left = 4 && first = at 6 && answered = at 7 && next = 3)

let () =
  List.iter taken_over [ 0; 1000; 0xffff_ffff - 7 ];
  let start = 0xffff_ffff - 100 in
  let buf, f, b = make start in
  (* across the wrap: 1000 requests and responses, each consumed once *)
  let seen = ref [] and answered = ref 0 in
  for round = 0 to 9 do
    for k = 0 to 99 do request f (round * 100 + k) done;
    ignore (F.push_requests_and_check_notify f);
    B.ack_requests b (fun slot -> seen := Int64.to_int (Cstruct.LE.get_uint64 slot 0) :: !seen);
    for _ = 0 to 99 do ignore (B.next_res_id b) done;
    ignore (B.push_responses_and_check_notify b);
    F.ack_responses f (fun _ -> incr answered)
  done;
  check "wrap: every request consumed once, in order" (List.rev !seen = List.init 1000 Fun.id);
  check "wrap: every response consumed once" (!answered = 1000);
  check "wrap: shared indices are 32-bit" (get buf 0 = (start + 1000) land 0xffff_ffff);
  (* nothing new: no notification, whatever the peer armed *)
  check "front: nothing pushed, no notification" (not (F.push_requests_and_check_notify f));
  check "back: nothing pushed, no notification" (not (B.push_responses_and_check_notify b));
  (* one new request after the backend armed req_event: one notification *)
  request f 0;
  check "front: a request after the peer armed, notification" (F.push_requests_and_check_notify f);
  request f 1;
  check "front: a second one before the peer looked, none" (not (F.push_requests_and_check_notify f));
  (* take_requests leaves req_event alone, ack_requests re-arms it *)
  let ev0 = get buf 4 in
  let n = ref 0 in
  B.take_requests b (fun _ -> incr n);
  check "take_requests: takes what is posted" (!n = 2);
  check "take_requests: req_event unchanged" (get buf 4 = ev0);
  request f 2;
  check "front: after take_requests, a refill does not notify" (not (F.push_requests_and_check_notify f));
  B.ack_requests b (fun _ -> incr n);
  check "ack_requests: re-arms req_event" (get buf 4 = (get buf 0 + 1) land 0xffff_ffff);
  (* the backend took everything pushed and armed for the next request *)
  check "front: req_event_is_next once the backend took the push" (F.req_event_is_next f);
  request f 3;
  check "front: not once another request is queued" (not (F.req_event_is_next f));
  (* a producer index the protocol cannot produce is refused *)
  let buf, _f, b = make 5 in
  put buf 0 (5 + 100_000);
  check "overflow: refused before anything is consumed"
    (match B.take_requests b (fun _ -> failwith "consumed") with
     | () -> false | exception Ring.Ring_overflow _ -> true);
  exit (if !failures = 0 then 0 else 1)
