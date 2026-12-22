(* mirage-net-xen, as patched in duniverse/, over the simulated Xen: frames
   that come with a GSO descriptor (an extra_info slot of io/netif.h), read
   by a ring's far end slot by slot. The peer is played by hand: the test
   writes the slots itself, so that it can write them wrong. *)

module N = Dispatcher.Netif
module St = Xen_os.Stats
module Xen = Xen_os.Xen

let failures = ref 0
let check name ok =
  Printf.printf "%s %s\n%!" (if ok then "PASS" else "FAIL") name;
  if not ok then incr failures

let mac = Macaddr.of_string_exn
let u32 buf off = Int32.to_int (Cstruct.LE.get_uint32 buf off) land 0xffff_ffff
let set_u32 buf off v = Cstruct.LE.set_uint32 buf off (Int32.of_int (v land 0xffff_ffff))
let now p = match Lwt.poll p with Some x -> x | None -> failwith "blocked"

let dom_fw = 1 and dom_cl = 2
let next_vif = ref 100

(* every event pending, delivered *)
let drain () =
  let module A = Xen_os.Activations in
  while not (Queue.is_empty A.runq) do
    let p = Queue.pop A.runq in
    St.current := Hashtbl.find Xen_os.Eventchn.owner p;
    ignore (A.deliver_one p)
  done

let front ~dom ~backend =
  St.current := dom;
  incr next_vif;
  now (N.test_front ~vif_id:!next_vif ~backend_id:backend ~mac:(mac "00:16:3e:5e:6c:14")
         ~mtu:1500 ~peer_accepts_gso_v4:false ())

(* The transmit ring of a client played by hand: 256 slots of 12 bytes from
   byte 64 of the shared page, req_prod at 0, rsp_prod at 8. *)
type client = {
  dev : N.t; (* the client's end: its ring page and its event channel *)
  tx : Cstruct.t;
  mutable prod : int;
  mutable seen : int; (* the responses read *)
  mutable got : (string * int * int) list; (* what the firewall's backend handed up, last first *)
}

(* A client on [dev], the firewall's end of it [fc] listening. *)
let connected dev fc =
  let c = { dev; tx = N.test_tx_sring dev; prod = 0; seen = 0; got = [] } in
  Lwt.on_any (N.listen_csum fc (fun f ~csum ~gso_size ->
      c.got <- (Cstruct.to_string f, csum, gso_size) :: c.got;
      Lwt.return_unit))
    (fun _ -> check "a backend that stops listening" false)
    (fun ex -> check ("a backend that stops listening: " ^ Printexc.to_string ex) false);
  drain ();
  c

let client ?(gso = true) () =
  let dev = front ~dom:dom_cl ~backend:dom_fw in
  St.current := dom_fw;
  connected dev
    (now (N.test_back ~accepts_gso_v4:gso ~domid:dom_cl ~device_id:!next_vif
            ~frontend_mac:(mac "00:16:3e:5e:6c:14") ~mac:(mac "fe:ff:ff:ff:ff:ff") ~mtu:1500
            ~front:dev ~peer_accepts_gso_v4:false ()))

(* The same through the handshake of a vif on Xen: the backend's side of
   it over xenstore's table, with the key it wrote for its client. *)
let served ?accept_gso () =
  let dev = front ~dom:dom_cl ~backend:dom_fw in
  let back = Printf.sprintf "backend/vif/%d/%d" dom_cl !next_vif in
  let own = Printf.sprintf "/local/domain/%d/device/vif/%d" dom_cl !next_vif in
  let (tx, rx), port = N.test_rings dev in
  List.iter (fun (dir, k, v) -> now (Xen_os.Xs.write () (dir ^ "/" ^ k) v))
    [ (back, "frontend", own); (back, "frontend-id", string_of_int dom_cl);
      (own, "backend", back); (own, "backend-id", string_of_int dom_fw);
      (own, "mac", "00:16:3e:5e:6c:14"); (own, "tx-ring-ref", Int32.to_string tx);
      (own, "rx-ring-ref", Int32.to_string rx); (own, "event-channel", port); (own, "state", "3") ];
  St.current := dom_fw;
  let fc = now (N.make_backend ?accept_gso ~domid:dom_cl ~device_id:!next_vif ()) in
  (connected dev fc, now (Xen_os.Xs.read () (back ^ "/feature-gso-tcpv4")))

(* One granted page a slot of a frame, its bytes telling the page and the
   place. *)
let pages_ = Array.init 32 (fun k ->
    let page = Io_page.get 1 in
    let b = Io_page.to_cstruct page in
    for i = 0 to 4095 do Cstruct.set_uint8 b i ((i * 7 + k * 31 + i / 256) land 0xff) done;
    let g = now (Xen.Export.get ()) in
    Xen.Export.grant_access ~domid:dom_fw ~writable:false g page;
    (g, b))

(* NETTXF_* and XEN_NETIF_EXTRA_* *)
let csum_blank = 1 and data_validated = 2 and more_data = 4 and extra_info = 8
let okay = 0 and error = 0xffff and null = 1
let extra_more = 1

type slot =
  | Request of { page : int; offset : int; size : int; flags : int }
  | Descriptor of { typ : int; flags : int; gso_size : int; gso_type : int }

let descriptor ?(typ = 1) ?(flags = 0) ?(gso_type = 1) gso_size = Descriptor { typ; flags; gso_size; gso_type }

(* Writes the slots, says so, and returns them as they stand in the ring. *)
let send c slots =
  let raw = List.map (fun s ->
      let slot = Cstruct.sub c.tx (64 + 12 * (c.prod land 255)) 12 in
      (match s with
       | Request { page; offset; size; flags } ->
         set_u32 slot 0 (fst pages_.(page)); Cstruct.LE.set_uint16 slot 4 offset; Cstruct.LE.set_uint16 slot 6 flags;
         Cstruct.LE.set_uint16 slot 8 (c.prod land 255); Cstruct.LE.set_uint16 slot 10 size
       | Descriptor { typ; flags; gso_size; gso_type } ->
         (* the last four bytes stay as an earlier request left them *)
         Cstruct.set_uint8 slot 0 typ; Cstruct.set_uint8 slot 1 flags; Cstruct.LE.set_uint16 slot 2 gso_size;
         Cstruct.set_uint8 slot 4 gso_type; Cstruct.set_uint8 slot 5 0; Cstruct.LE.set_uint16 slot 6 0);
      c.prod <- c.prod + 1;
      Cstruct.to_string slot) slots in
  set_u32 c.tx 0 c.prod;
  St.current := dom_cl;
  N.test_notify c.dev;
  drain ();
  Array.of_list raw

(* The responses since the last look: (id, status), a NULL's id left out as
   nobody reads it. *)
let responses c =
  let rsp_prod = u32 c.tx 8 in
  let r = List.init (rsp_prod - c.seen) (fun k ->
      let at = 64 + 12 * ((c.seen + k) land 255) in
      let status = Cstruct.LE.get_uint16 c.tx (at + 2) in
      ((if status = null then -1 else Cstruct.LE.get_uint16 c.tx at), status)) in
  c.seen <- rsp_prod;
  r

let show r = String.concat " " (List.map (fun (id, st) ->
    if st = okay then Printf.sprintf "%d:ok" id else if st = null then "null"
    else if st = error then Printf.sprintf "%d:error" id else Printf.sprintf "%d:%x" id st) r)

let unanswered c = c.prod - u32 c.tx 8

(* A frame of three pages and a descriptor, whose first request says 1000
   bytes for the whole frame where the other two alone hold 8192. *)
let malformed =
  [ Request { page = 0; offset = 0; size = 1000; flags = csum_blank lor data_validated lor extra_info lor more_data };
    descriptor 1460;
    Request { page = 1; offset = 0; size = 4096; flags = more_data };
    Request { page = 2; offset = 0; size = 4096; flags = 0 } ]

(* What a frame of these slots holds: each request's bytes in its page, the
   first one's what the others leave of the size it says. *)
let content slots =
  let rs = List.filter_map (function Request r -> Some (r.page, r.offset, r.size) | Descriptor _ -> None) slots in
  match rs with
  | [] -> ""
  | (page, offset, size) :: rest ->
    let first = size - List.fold_left (fun n (_, _, s) -> n + s) 0 rest in
    String.concat "" (List.map (fun (page, offset, size) ->
        Cstruct.to_string (snd pages_.(page)) ~off:offset ~len:size) ((page, offset, first) :: rest))

(* A frame as Linux's netfront lays one out: [first] bytes of headers at
   [at], then the pieces; [extra] descriptors after the first request. *)
let frame ?(flags = csum_blank lor data_validated) ?(at = 0) ?size ?(first = 66) ?(extra = [ descriptor 1460 ]) pieces =
  let n = List.length pieces in
  let total = match size with Some s -> s | None -> first + List.fold_left (fun n (_, s) -> n + s) 0 pieces in
  let more k = if k < n then more_data else 0 in
  Request { page = 0; offset = at; size = total land 0xffff;
            flags = flags lor (if extra = [] then 0 else extra_info) lor more 0 }
  :: extra
  @ List.mapi (fun k (offset, size) -> Request { page = k + 1; offset; size; flags = more (k + 1) }) pieces

let reader () =
  let c = client () in
  let good = frame [ (0, 4096); (100, 2000) ] in
  (* [slots] sent, with a good frame after them: taken whole or dropped,
     with every slot answered as it should be, and the reader in step. *)
  let expect ?(gso = 1460) ?(csum = Netif.Csum.blank) name slots taken =
    c.got <- [];
    let at = c.prod in
    ignore (send c slots);
    let r = responses c in
    let ids = List.concat (List.mapi (fun k s -> match s with Request _ -> [ (at + k) land 255 ] | Descriptor _ -> []) slots) in
    let want = List.sort compare (List.map (fun id -> (id, if taken then okay else error)) ids
                                  @ List.filter_map (function Descriptor _ -> Some (-1, null) | Request _ -> None) slots) in
    let answered = List.sort compare r = want in
    let got = c.got = (if taken then [ (content slots, csum, gso) ] else []) in
    c.got <- [];
    ignore (send c good);
    ignore (responses c);
    let after = c.got = [ (content good, Netif.Csum.blank, 1460) ] in
    check (Printf.sprintf "%s: %s, %d slots answered%s%s%s" name (if taken then "taken" else "dropped") (List.length r)
             (if answered then "" else " WRONG (" ^ show r ^ ")") (if got then "" else " WRONG FRAME")
             (if after then "" else ", THE NEXT FRAME LOST"))
      (answered && got && after)
  in
  let pages n = List.init n (fun _ -> (0, 3000)) in
  expect "a frame of headers and two pieces" good true;
  expect "one request, no descriptor" ~gso:0 (frame ~first:1514 ~extra:[] []) true;
  expect "one request, a descriptor" (frame ~first:1514 []) true;
  expect "a full checksum" ~csum:Netif.Csum.none (frame ~flags:0 (pages 3)) true;
  expect "18 requests after the first" (frame (pages 18)) true;
  expect "19 requests after the first" (frame (pages 19)) false;
  expect "18 requests after the first, no descriptor" ~gso:0 (frame ~extra:[] (List.init 18 (fun _ -> (0, 80)))) true;
  expect "19 requests after the first, no descriptor" (frame ~extra:[] (List.init 19 (fun _ -> (0, 80)))) false;
  let full = List.init 15 (fun _ -> (0, 4096)) in (* 61440 *)
  expect "65,535 bytes" (frame (full @ [ (7, 4029) ])) true;
  expect "65,536 bytes, whose size reads 0" (frame (full @ [ (7, 4030) ])) false;
  expect "a first piece of 14 bytes" (frame ~first:14 (pages 2)) true;
  expect "a first piece of 13 bytes" (frame ~first:13 (pages 2)) false;
  expect "a first piece up to its page's end" (frame ~at:4030 (pages 2)) true;
  expect "a first piece past its page" (frame ~at:4031 (pages 2)) false;
  expect "a piece up to its page's end" (frame [ (1096, 3000) ]) true;
  expect "a piece past its page" (frame [ (1097, 3000) ]) false;
  expect "a request at 65,535 in its page" (frame [ (65535, 100) ]) false;
  expect "pieces that fill the frame but for the first's 14" (frame ~size:6014 (pages 2)) true;
  expect "pieces of more bytes than the frame" (frame ~size:5999 (pages 2)) false;
  expect "pieces of no bytes" (frame [ (0, 0); (0, 4096); (4096, 0); (0, 10); (9, 0) ]) true;
  expect "a segment size of 1" ~gso:1 (frame ~extra:[ descriptor 1 ] (pages 2)) true;
  expect "a segment size of 65,535" ~gso:65535 (frame ~extra:[ descriptor 65535 ] (pages 2)) true;
  expect "a segment size of 0" (frame ~extra:[ descriptor 0 ] (pages 2)) false;
  expect "TCP over IPv6" (frame ~extra:[ descriptor ~gso_type:2 1440 ] (pages 2)) false;
  expect "a segmentation type of 0" (frame ~extra:[ descriptor ~gso_type:0 1440 ] (pages 2)) false;
  expect "a descriptor of type 0" (frame ~extra:[ descriptor ~typ:0 1460 ] (pages 2)) false;
  expect "a descriptor of type 6" (frame ~extra:[ descriptor ~typ:6 1460 ] (pages 2)) false;
  expect "a multicast request" (frame ~extra:[ descriptor ~typ:2 1460 ] []) false;
  (* netback answers it at once, whatever its request says of more *)
  expect "a multicast request that promises more"
    [ Request { page = 0; offset = 0; size = 60; flags = extra_info lor more_data }; descriptor ~typ:3 1460 ] false;
  let hash = descriptor ~typ:4 ~flags:extra_more 77 in
  expect "a hash, then the segment size" (frame ~extra:[ hash; descriptor 1400 ] (pages 2)) ~gso:1400 true;
  expect "a hash alone" (frame ~extra:[ descriptor ~typ:4 77 ] (pages 2)) ~gso:0 true;
  expect "two segment sizes, the last one counts"
    (frame ~extra:[ descriptor ~flags:extra_more 900; descriptor 1300 ] (pages 2)) ~gso:1300 true;
  expect "a bad descriptor before a good one" (frame ~extra:[ descriptor ~flags:extra_more ~typ:0 1; descriptor 1300 ] (pages 2)) false;
  expect "a descriptor that promises another, and none there"
    [ Request { page = 0; offset = 0; size = 1514; flags = extra_info }; descriptor ~flags:extra_more 1460 ] false;
  expect "a request that promises a descriptor, and none there"
    [ Request { page = 0; offset = 0; size = 1514; flags = extra_info } ] false;
  expect "a frame that ends where another piece is promised"
    (match List.rev (frame (pages 3)) with _ :: r -> List.rev r | [] -> []) false;
  (* extra_info counts on the first request only (netback looks nowhere else) *)
  expect "extra_info on a further request"
    (List.map (function Request r when r.page = 1 -> Request { r with flags = r.flags lor extra_info } | s -> s) (frame (pages 2)))
    true;
  (* a copy that fails: that slot in error, the others fine, no frame *)
  c.got <- [];
  let at = c.prod in
  St.fail_gref := fst pages_.(2);
  ignore (send c (frame (pages 3)));
  St.fail_gref := -1;
  let r = responses c in
  check (Printf.sprintf "a piece whose copy fails: %s" (show r))
    (List.sort compare r = List.sort compare
       [ (-1, null); (at land 255, okay); ((at + 2) land 255, okay); ((at + 3) land 255, error); ((at + 4) land 255, okay) ]
     && c.got = []);
  (* the handshake, and then the same frame *)
  let c, key = served ~accept_gso:true () in
  ignore (send c good);
  check "asked to take them, a backend writes feature-gso-tcpv4 = 1, and takes them"
    (key = "1" && c.got = [ (content good, Netif.Csum.blank, 1460) ]);
  let not_told = List.map (fun (c, key) ->
      ignore (send c (frame ~extra:[] [ (0, 1000) ]));
      key = "0" && c.got = [ (content (frame ~extra:[] [ (0, 1000) ]), Netif.Csum.blank, 0) ])
      [ served (); served ~accept_gso:false () ] in
  check "not asked, it writes 0" (not_told = [ true; true ]);
  (* what a client that was not told so sends is read as before *)
  let c = client ~gso:false () in
  ignore (send c (frame ~extra:[] [ (0, 1000) ]));
  check "a client without the feature: a frame of two requests handed up"
    (c.got = [ (content (frame ~extra:[] [ (0, 1000) ]), Netif.Csum.blank, 0) ] && unanswered c = 0)

(* The same slots read by a transcription of xenvif_tx_build_gops
   (xenvif_get_extras, xenvif_count_requests, xenvif_set_skb_gso), which
   takes each slot's bytes for what the slots before it say they are: the
   frames it hands on, and where it would have disabled the device. *)
type linux = Skb of string * int (* gso_size *) | Dropped | Fatal

let linux_reads (a : string array) =
  let n = Array.length a in
  let u16 k o = Char.code a.(k).[o] lor (Char.code a.(k).[o + 1] lsl 8) in
  let gref k = u16 k 0 lor (u16 k 2 lsl 16) and offset k = u16 k 4 and flags k = u16 k 6 and size k = u16 k 10 in
  let page g = Array.find_opt (fun (g', _) -> g' = g) pages_ in
  let result = ref [] in
  let say r = result := r :: !result in
  let exception Disabled in
  let cons = ref 0 in
  (try
     while !cons < n do
       let first = !cons in
       incr cons;
       let gso = ref None and mcast = ref false in
       if flags first land extra_info <> 0 then begin
         let more = ref true in
         while !more do
           if !cons >= n then raise Disabled;
           let typ = Char.code a.(!cons).[0] and fl = Char.code a.(!cons).[1] in
           if typ = 0 || typ >= 6 then raise Disabled;
           if typ = 1 then gso := Some (u16 !cons 2, Char.code a.(!cons).[4]);
           if typ = 2 || typ = 3 then mcast := true;
           incr cons;
           more := fl land 1 <> 0
         done
       end;
       if !mcast then say Dropped
       else begin
         let slots = ref 0 and left = ref (size first) and drop = ref false in
         let more = ref (flags first land more_data <> 0) in
         while !more do
           if !slots >= n - !cons then raise Disabled;
           if !slots >= 20 then raise Disabled;
           if !slots >= 18 then drop := true;
           let k = !cons + !slots in
           if size k > !left then drop := true;
           left := !left - size k;
           incr slots;
           if offset k + size k > 4096 then raise Disabled;
           more := flags k land more_data <> 0
         done;
         let pieces = first :: List.init !slots (fun i -> !cons + i) in
         cons := !cons + !slots;
         if !drop then say Dropped
         else if !left < 14 then say Dropped
         else if offset first + !left > 4096 then raise Disabled
         else begin
           (match !gso with
            | Some (0, _) -> raise Disabled
            | Some (_, t) when t <> 1 -> raise Disabled (* IPv6 is not offered *)
            | _ -> ());
           match List.map (fun k -> k, (if k = first then !left else size k), page (gref k)) pieces with
           | l when List.for_all (fun (_, len, p) -> len = 0 || p <> None) l ->
             say (Skb (String.concat "" (List.map (fun (k, len, p) -> match p with
                 | Some (_, b) when len > 0 -> Cstruct.to_string b ~off:(offset k) ~len
                 | _ -> "") l),
                       match !gso with Some (s, _) -> s | None -> 0))
           | _ -> say Dropped (* a copy that fails *)
         end
       end
     done
   with Disabled -> say Fatal);
  List.rev !result

(* Pushes of a few frames each, most of them near a limit: the same frames
   out of both readers, up to where Linux disables the device, and every
   slot of every push answered. *)
let against_linux () =
  let rnd = Random.State.make [| 0x6507 |] in
  let int n = Random.State.int rnd n in
  let pick l = List.nth l (int (List.length l)) in
  let c = client () in
  let pushes = 20_000 in
  let wrong = ref 0 and lost = ref 0 and skbs = ref 0 and dropped = ref 0 and fatal = ref 0 and slots_ = ref 0 in
  for _ = 1 to pushes do
    let one () =
      let n = pick [ 0; 1; 2; 3; 16; 17; 18; 19; 20 ] in
      let piece _ = match int 12 with
        | 0 -> (pick [ 0; 1; 4096 ], 0)
        | 1 -> let s = int 4096 in (4096 - s, s)
        | 2 when int 40 = 0 -> (2000, 2097)
        | _ -> let s = 1 + int (if n > 15 then 3600 else 4096) in (int (4097 - s), s) in
      let pieces = List.init n piece in
      let first = pick [ 14; 66; 66; 66; 13; 1514; 4096 ] in
      let at = pick [ 0; 0; 0; 4096 - first; (if int 40 = 0 then 4097 - first else 0) ] in
      let size = if int 12 = 0 then Some (int 65536) else None in
      let extra = match int 12 with
        | 0 | 1 | 2 -> []
        | 3 -> [ descriptor ~typ:4 ~flags:extra_more (int 65536); descriptor 1448 ]
        | 4 when int 20 = 0 -> [ pick [ descriptor 0; descriptor ~typ:0 1; descriptor ~typ:6 1; descriptor ~gso_type:2 1 ] ]
        | 5 when int 4 = 0 -> [ descriptor ~typ:(2 + int 2) 1460 ]
        | 6 -> [ descriptor ~typ:5 1 ]
        | _ -> [ descriptor (1 + int 65535) ] in
      let f = frame ~at ?size ~first ~extra pieces in
      (* now and then a frame that lacks a slot: the next frame's first is
         then read in its place *)
      if int 60 = 0 && n > 0 then (let k = int (List.length f) in List.filteri (fun i _ -> i <> k) f) else f
    in
    let rec build acc left =
      let f = one () in
      if List.length f > left then acc
      else if int 4 = 0 then acc @ f
      else build (acc @ f) (left - List.length f) in
    let slots = build [] 256 in
    c.got <- [];
    let raw = send c slots in
    let want = linux_reads raw in
    let r = responses c in
    slots_ := !slots_ + List.length slots;
    if List.length r <> List.length slots || unanswered c <> 0 then incr lost;
    let rec same want got = match want, got with
      | Fatal :: _, _ -> incr fatal; true (* what follows is not read by Linux *)
      | Dropped :: want, got -> incr dropped; same want got
      | Skb (d, g) :: want, (d', _, g') :: got -> incr skbs; d = d' && g = g' && same want got
      | [], [] -> true
      | _ -> false in
    if not (same want (List.rev c.got)) then incr wrong
  done;
  check (Printf.sprintf "%d pushes (%d slots) read as xenvif_tx_build_gops reads them: %d frames, %d dropped, %d times past \
                         where it disables the device; %d pushes read otherwise, %d not answered slot for slot"
           pushes !slots_ !skbs !dropped !fatal !wrong !lost)
    (!wrong = 0 && !lost = 0 && !skbs > 10_000 && !dropped > 1_000 && !fatal > 1_000)

let () =
  Logs.set_level None;
  (* A frame dropped for what its slots say: every slot it took is answered,
     the descriptor's with NULL, as Linux's netback does (xenvif_tx_err). A
     slot left unanswered is lost to the client for good. *)
  let c = client () in
  ignore (send c malformed);
  let r = responses c in
  check (Printf.sprintf "a malformed GSO frame: its four slots answered (%s)" (show r))
    (List.sort compare r = [ (-1, null); (0, error); (2, error); (3, error) ] && unanswered c = 0);
  let sent = ref 0 in
  while !sent < 256 && 256 - unanswered c >= 4 do ignore (send c malformed); incr sent done;
  check (Printf.sprintf "256 malformed GSO frames: %d sent, %d slots never answered" !sent (unanswered c))
    (!sent = 256 && unanswered c = 0);
  check "nothing of them handed up" (c.got = []);
  (* A frame of more fragments than a batch copies at once. *)
  let c = client () in
  let n = 65 in
  ignore (send c (List.concat (List.init n (fun i ->
      let flags = if i < n - 1 then more_data else 0 in
      if i = 0 then
        [ Request { page = 0; offset = 0; size = 100 * n; flags = flags lor csum_blank lor data_validated lor extra_info };
          descriptor 1460 ]
      else [ Request { page = 0; offset = 0; size = 100; flags } ]))));
  let r = responses c in
  check (Printf.sprintf "a GSO frame of %d requests: %d slots, %d answered, %d with an error" n c.prod
           (List.length r) (List.length (List.filter (fun (_, st) -> st = error) r)))
    (List.length r = n + 1 && unanswered c = 0 && c.got = []);
  reader ();
  against_linux ();
  (* The receive ring's side of it: our frontend (the uplink) and a netvm
     that answers one page of an aggregated frame with an error, as it does
     when its copy into that page failed. The frame is dropped; the page
     behind the descriptor's slot has to come back with the others. *)
  let raw a b c d =
    let s = Bytes.create 8 in
    List.iteri (fun i v -> Bytes.set_uint16_le s (2 * i) v) [ a; b; c; d ];
    Bytes.to_string s in
  let page = String.make 4096 'x' in
  (* id, offset, flags, status; NETRXF_data_validated 1, more_data 4,
     extra_info 8 *)
  let frame last =
    [ (raw 0 0 (1 lor 4 lor 8) 4096, page); (raw 1 1448 1 0, ""); (raw 0 0 4 4096, page); last ] in
  let whole = frame (raw 0 0 0 100, String.make 100 'x') in
  let try_bad name bad =
    let cl = front ~dom:dom_cl ~backend:dom_fw in
    St.current := dom_fw;
    let fc = now (N.test_back ~domid:dom_cl ~device_id:!next_vif ~frontend_mac:(mac "00:16:3e:5e:6c:14")
                    ~mac:(mac "fe:ff:ff:ff:ff:ff") ~mtu:1500 ~front:cl ~peer_accepts_gso_v4:true ()) in
    let delivered = ref 0 in
    St.current := dom_cl;
    ignore (N.listen cl ~header_size:14 (fun _ -> incr delivered; Lwt.return_unit));
    drain ();
    let write f = St.current := dom_fw; let ok = N.test_rx_write_raw fc f in drain (); ok in
    let pages0 = N.test_rx_pages cl in
    let taken = ref 0 in
    for _ = 1 to 300 do if write bad then incr taken done;
    check (Printf.sprintf "frontend: 300 aggregated frames %s: %d taken, %d of %d pages left, %d handed up" name
             !taken (N.test_rx_pages cl) pages0 !delivered)
      (!taken = 300 && N.test_rx_pages cl = pages0 && !delivered = 0);
    let ok = write whole in
    check "frontend: a whole one after them is handed up, its pages back"
      (ok && !delivered = 1 && N.test_rx_pages cl = pages0) in
  try_bad "with an error in their last page" (frame (raw 0 0 0 error, ""));
  try_bad "whose last piece runs past its page" (frame (raw 0 4000 0 100, String.make 96 'x'));
  exit (if !failures = 0 then 0 else 1)
