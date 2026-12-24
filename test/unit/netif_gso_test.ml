(* mirage-net-xen, as patched in duniverse/, over the simulated Xen: frames
   that come with a GSO descriptor (an extra_info slot of io/netif.h), read
   by a ring's far end slot by slot. The peer is played by hand: the test
   writes the slots itself, so that it can write them wrong. *)

open Lwt.Infix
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

let dom_fw = 1 and dom_cl = 2 and dom_nv = 3
let next_vif = ref 100

(* every event pending, delivered, and what waits for the next turn of the
   main loop, as mirage-xen's main.ml does *)
let rec drain () =
  let module A = Xen_os.Activations in
  while not (Queue.is_empty A.runq) do
    let p = Queue.pop A.runq in
    St.current := Hashtbl.find Xen_os.Eventchn.owner p;
    ignore (A.deliver_one p)
  done;
  if Lwt.paused_count () > 0 then begin Lwt.wakeup_paused (); drain () end

let front ?send_gso ?(peer_gso = false) ~dom ~backend () =
  St.current := dom;
  incr next_vif;
  now (N.test_front ?send_gso ~vif_id:!next_vif ~backend_id:backend ~mac:(mac "00:16:3e:5e:6c:14")
         ~mtu:1500 ~peer_accepts_gso_v4:peer_gso ())

(* The log's lines while [f] runs, last first, debug ones left out. *)
let logged f =
  let said = ref [] in
  Logs.set_level (Some Logs.Info);
  Logs.set_reporter { Logs.report = fun _ _ ~over k msgf ->
      msgf (fun ?header:_ ?tags:_ fmt ->
          Format.kasprintf (fun s -> said := s :: !said; over (); k ()) fmt) };
  f ();
  Logs.set_level None;
  !said

(* Whether the callbacks of the listeners below fail. *)
let failing = ref false
let fail_if_told () = if !failing then failwith "a callback's"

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
let connected ?accept dev fc =
  let c = { dev; tx = N.test_tx_sring dev; prod = 0; seen = 0; got = [] } in
  Lwt.on_any (N.listen_csum ?accept fc (fun f ~csum ~gso_size ->
      fail_if_told ();
      c.got <- (Cstruct.to_string f, csum, gso_size) :: c.got;
      Lwt.return_unit))
    (fun _ -> check "a backend that stops listening" false)
    (fun ex -> check ("a backend that stops listening: " ^ Printexc.to_string ex) false);
  drain ();
  c

let client ?accept ?(gso = true) () =
  let dev = front ~dom:dom_cl ~backend:dom_fw () in
  St.current := dom_fw;
  connected ?accept dev
    (now (N.test_back ~accepts_gso_v4:gso ~domid:dom_cl ~device_id:!next_vif
            ~frontend_mac:(mac "00:16:3e:5e:6c:14") ~mac:(mac "fe:ff:ff:ff:ff:ff") ~mtu:1500
            ~front:dev ~peer_accepts_gso_v4:false ()))

(* The same through the handshake of a vif on Xen: the backend's side of
   it over xenstore's table, with the key it wrote for its client. *)
let served ?accept_gso () =
  let dev = front ~dom:dom_cl ~backend:dom_fw () in
  let back = Printf.sprintf "backend/vif/%d/%d" dom_cl !next_vif in
  let own = Printf.sprintf "/local/domain/%d/device/vif/%d" dom_cl !next_vif in
  let (tx, rx), port = N.test_rings dev in
  List.iter (fun (dir, k, v) -> now (Xen_os.Xs.write None (dir ^ "/" ^ k) v))
    [ (back, "frontend", own); (back, "frontend-id", string_of_int dom_cl); (back, "online", "1"); (back, "state", "1");
      (own, "backend", back); (own, "backend-id", string_of_int dom_fw);
      (own, "mac", "00:16:3e:5e:6c:14"); (own, "tx-ring-ref", Int32.to_string tx);
      (own, "rx-ring-ref", Int32.to_string rx); (own, "event-channel", port); (own, "state", "3") ];
  St.current := dom_fw;
  let fc = now (N.make_backend ?accept_gso ~domid:dom_cl ~device_id:!next_vif ()) in
  (connected dev fc, now (Xen_os.Xs.read None (back ^ "/feature-gso-tcpv4")))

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
     with every slot answered as it should be, in the order of the slots,
     and the reader in step. *)
  let expect ?(gso = 1460) ?(csum = Netif.Csum.blank) name slots taken =
    c.got <- [];
    let at = c.prod in
    ignore (send c slots);
    let r = responses c in
    let want = List.mapi (fun k s -> match s with
        | Request _ -> ((at + k) land 255, if taken then okay else error)
        | Descriptor _ -> (-1, null)) slots in
    let answered = r = want in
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
    (r = [ (at land 255, okay); (-1, null); ((at + 2) land 255, okay); ((at + 3) land 255, error); ((at + 4) land 255, okay) ]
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

(* The same slots as Linux's netback reads them (linux_netback.ml): the
   frames it hands on, and where it would have disabled the device. *)
type linux = Skb of string * int (* gso_size *) | Dropped | Fatal

let linux_reads slots =
  List.map (function
      | Linux_netback.Skb s -> Skb (s.data, s.gso_size) | Dropped -> Dropped | Fatal _ -> Fatal)
    (Linux_netback.reads slots)

(* Pushes of a few frames each, most of them near a limit: the same frames
   out of both readers, up to where Linux disables the device, and every
   slot of every push answered, each in its place. *)
let against_linux () =
  let rnd = Random.State.make [| 0x6507 |] in
  let int n = Random.State.int rnd n in
  let pick l = List.nth l (int (List.length l)) in
  let c = client () in
  let pushes = 20_000 in
  let wrong = ref 0 and lost = ref 0 and skbs = ref 0 and dropped = ref 0 and fatal = ref 0 and slots_ = ref 0 in
  (* a slot's id is its place from the start, also where a descriptor is
     written before any request and then read as one *)
  for k = 0 to 255 do Cstruct.LE.set_uint16 c.tx (64 + 12 * k + 8) k done;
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
    let at = c.prod in
    let raw = send c slots in
    let want = linux_reads raw in
    let r = responses c in
    slots_ := !slots_ + List.length slots;
    let in_place k (id, status) = status = null || id = (at + k) land 255 in
    if List.length r <> List.length slots || unanswered c <> 0 || List.mem false (List.mapi in_place r) then incr lost;
    let rec same want got = match want, got with
      | Fatal :: _, _ -> incr fatal; true (* what follows is not read by Linux *)
      | Dropped :: want, got -> incr dropped; same want got
      | Skb (d, g) :: want, (d', _, g') :: got -> incr skbs; d = d' && g = g' && same want got
      | [], [] -> true
      | _ -> false in
    if not (same want (List.rev c.got)) then incr wrong
  done;
  check (Printf.sprintf "%d pushes (%d slots) read as xenvif_tx_build_gops reads them: %d frames, %d dropped, %d times past \
                         where it disables the device; %d pushes read otherwise, %d not answered slot by slot"
           pushes !slots_ !skbs !dropped !fatal !wrong !lost)
    (!wrong = 0 && !lost = 0 && !skbs > 10_000 && !dropped > 1_000 && !fatal > 1_000)

(* A client that was not told to send GSO frames, as all are without
   --client-gso, and that writes what it likes into its requests: each is
   answered, in its place and once, and what follows is read. One left out
   is a slot the client never has back. *)
let without_the_feature () =
  let lines = ref 0 in
  Logs.set_reporter { Logs.report = fun _ level ~over k _ -> if level <> Logs.Debug then incr lines; over (); k () };
  Logs.set_level (Some Logs.Info);
  let one ?(flags = 0) ?(size = 100) ?(page = 0) offset = Request { page; offset; size; flags } in
  let c = client ~gso:false () in
  let good = [ one 0 ~size:60 ] in
  let expect name slots want =
    c.got <- [];
    let at = c.prod in
    ignore (send c slots);
    let r = responses c in
    let answered = r = List.mapi (fun k st -> ((at + k) land 255, st)) want in
    let nothing = c.got = [] in
    ignore (send c good);
    ignore (responses c);
    check (Printf.sprintf "without the feature, %s: %d of %d slots answered (%s)%s%s" name (List.length r) (List.length slots)
             (show r) (if nothing then "" else ", HANDED UP") (if List.length c.got = 1 then "" else ", THE NEXT FRAME LOST"))
      (answered && nothing && List.length c.got = 1 && unanswered c = 0) in
  expect "a request at 4097 in its page" [ one 4097 ] [ error ];
  expect "one at 65,535" [ one 65535 ] [ error ];
  expect "a frame whose first piece begins past its page"
    [ one 4097 ~size:300 ~flags:more_data; one 0 ~flags:more_data; one 0 ] [ error; error; error ];
  expect "a frame whose middle piece does"
    [ one 0 ~size:300 ~flags:more_data; one 5000 ~flags:more_data; one 0 ] [ error; error; error ];
  expect "a frame whose last piece does" [ one 0 ~size:200 ~flags:more_data; one 4097 ] [ error; error ];
  (* the page's very end holds no bytes, and none are asked for *)
  c.got <- [];
  ignore (send c [ one 0 ~size:100 ~flags:more_data; one 4096 ~size:0 ]);
  let r = responses c in
  check (Printf.sprintf "without the feature, a last piece of no bytes at 4096: taken (%s)" (show r))
    (List.map snd r = [ okay; okay ] && List.map (fun (f, _, _) -> String.length f) c.got = [ 100 ]);
  let lines0 = !lines in
  for _ = 1 to 1000 do ignore (send c [ one 4097 ]) done;
  for _ = 1 to 1000 do ignore (send c [ one 4000 ]) done; (* a copy that fails *)
  for _ = 1 to 1000 do ignore (send c [ one 0 ~flags:more_data ]) done;
  c.got <- [];
  ignore (send c good);
  check (Printf.sprintf "3000 more bad frames: %d slots never answered, %d log lines, then a good one %s"
           (unanswered c) (!lines - lines0) (if List.length c.got = 1 then "taken" else "LOST"))
    (unanswered c = 0 && !lines - lines0 <= 5 && List.length c.got = 1);
  Logs.set_level None;
  (* Requests drawn at random, some callbacks waiting: what becomes of each
     push is worked out here as well. *)
  let rnd = Random.State.make [| 0x0ff5 |] in
  let int n = Random.State.int rnd n in
  let pick l = List.nth l (int (List.length l)) in
  let sleepers = ref [] in
  let got = ref [] in
  let dev = front ~dom:dom_cl ~backend:dom_fw () in
  St.current := dom_fw;
  let fc = now (N.test_back ~accepts_gso_v4:false ~domid:dom_cl ~device_id:!next_vif
                  ~frontend_mac:(mac "00:16:3e:5e:6c:14") ~mac:(mac "fe:ff:ff:ff:ff:ff") ~mtu:1500
                  ~front:dev ~peer_accepts_gso_v4:false ()) in
  let listening = N.listen fc ~header_size:14 (fun f ->
      got := Cstruct.to_string f :: !got;
      if int 5 = 0 then (let t, u = Lwt.wait () in sleepers := u :: !sleepers; t) else Lwt.return_unit) in
  drain ();
  let c = { dev; tx = N.test_tx_sring dev; prod = 0; seen = 0; got = [] } in
  let refused_page = 31 in
  St.fail_gref := fst pages_.(refused_page);
  let pushes = 10_000 in
  let wrong = ref 0 and lost = ref 0 and slots_ = ref 0 and taken = ref 0 and dropped = ref 0 and past = ref 0 in
  for _ = 1 to pushes do
    let slots = List.init (1 + int 40) (fun _ ->
        Request { page = (if int 12 = 0 then refused_page else int 8);
                  offset = (match int 16 with 0 -> 4097 + int 61439 | 1 -> 4096 | 2 -> 4000 + int 96 | _ -> int 2048);
                  size = pick [ 0; 4096; int 65536; 4500; 1 + int 1600; 1 + int 1600; 1 + int 1600; 3000 + int 1600 ];
                  flags = (if int 3 = 0 then more_data else 0) lor (if int 10 = 0 then extra_info else 0) lor int 4 }) in
    let rec frames = function (* the slots of each, and whether its last one came *)
      | [] -> []
      | slots ->
        let rec cut acc = function
          | Request { flags; _ } as s :: rest when flags land more_data <> 0 -> cut (s :: acc) rest
          | s :: rest -> (List.rev (s :: acc), true), rest
          | [] -> (List.rev acc, false), [] in
        let f, rest = cut [] slots in
        f :: frames rest in
    let want = List.map (fun (slots, whole) ->
        let r = List.filter_map (function Request r -> Some (r.page, r.offset, r.size) | Descriptor _ -> None) slots in
        let total = match r with (_, _, size) :: _ -> size | [] -> 0 in
        let first = List.fold_left (fun n (_, _, size) -> n - size) (2 * total) r in
        if List.exists (fun (_, offset, _) -> offset > 4096) r then incr past;
        if not whole || first < 0 || List.exists (fun (_, offset, _) -> offset > 4096) r then (List.map (fun _ -> error) r, None)
        else begin
          let status k (page, offset, size) =
            if page = refused_page || offset + (if k = 0 then first else size) > 4096 then error else okay in
          let st = List.mapi status r in
          (st, if List.mem error st then None else Some (content slots))
        end) (frames slots) in
    got := [];
    let at = c.prod in
    ignore (send c slots);
    while !sleepers <> [] do
      let l = !sleepers in
      sleepers := [];
      St.current := dom_fw;
      List.iter (fun u -> Lwt.wakeup u ()) l;
      drain ()
    done;
    slots_ := !slots_ + List.length slots;
    let r = responses c in
    if r <> List.mapi (fun k st -> ((at + k) land 255, st)) (List.concat_map fst want) || unanswered c <> 0 then incr lost;
    let frames = List.filter_map snd want in
    taken := !taken + List.length frames;
    dropped := !dropped + List.length want - List.length frames;
    if List.rev !got <> frames then incr wrong
  done;
  St.fail_gref := -1;
  check (Printf.sprintf "without the feature, %d pushes at random (%d slots): %d frames, %d dropped, %d of them for a piece that \
                         begins past its page; %d pushes read otherwise, %d not answered slot by slot, the backend %s"
           pushes !slots_ !taken !dropped !past !wrong !lost (if Lwt.is_sleeping listening then "listens" else "STOPPED"))
    (!wrong = 0 && !lost = 0 && Lwt.is_sleeping listening && !taken > 10_000 && !dropped > 10_000 && !past > 5_000)

(* The transmit side: our frontend (the uplink), asked to send GSO frames to
   a netvm that takes them, here played by hand: it reads the slots as they
   stand and answers as Linux's netback does. *)
type netvm = { up : N.t; peer : Linux_netback.t }

let listening up callback =
  St.current := dom_fw;
  Lwt.on_any (N.listen_csum up callback)
    (fun r -> check "an uplink that stops listening" (r = Ok ()))
    (fun ex -> check ("an uplink that stops listening: " ^ Printexc.to_string ex) false)

let netvm ?(callback = fun _ ~csum:_ ~gso_size:_ -> Lwt.return_unit) up =
  listening up callback;
  let peer = Linux_netback.attach ~dom:dom_nv ~front_dom:dom_fw (N.test_rings up) in
  St.current := dom_fw;
  { up; peer }

let take nv = Linux_netback.take nv.peer

let wake nv = St.current := dom_nv; Xen_os.Eventchn.notify () nv.peer.port; drain (); St.current := dom_fw

(* One response a slot: the id of a request with its status, or NULL for a
   descriptor, [stale] standing where the id would be. *)
let answer nv l = Linux_netback.answer nv.peer l; drain (); St.current := dom_fw

let u16 s o = Char.code s.[o] lor (Char.code s.[o + 1] lsl 8)

(* The slots of a push told apart: each request's id, or a descriptor *)
let ids slots =
  let rec go k = if k >= Array.length slots then [] else
      let id = `Request (u16 slots.(k) 8) in
      if u16 slots.(k) 6 land extra_info <> 0 then id :: `Descriptor :: go (k + 2) else id :: go (k + 1) in
  go 0

let answers ?(status = fun _ -> okay) ~stale slots =
  List.mapi (fun k -> function `Request id -> (id, status k) | `Descriptor -> (stale, null)) (ids slots)

let sender () =
  let raised = ref 0 in
  let hook = !Lwt.async_exception_hook in
  Lwt.async_exception_hook := (fun _ -> incr raised);
  let header = Cstruct.of_string "\xfe\xff\xff\xff\xff\xff\x00\x16\x3e\x5e\x6c\x05\x08\x00" in
  let ip ?(salt = 0) n = Cstruct.of_string (String.init n (fun i -> Char.chr ((i * 7 + i / 251 + salt) land 0xff))) in
  let bytes ip = Cstruct.to_string header ^ Cstruct.to_string ip in
  let up = front ~send_gso:true ~peer_gso:true ~dom:dom_fw ~backend:dom_nv in
  let gso ?(csum = Netif.Csum.blank) ?(gso_size = 1448) up ip = St.current := dom_fw; N.write_gso up ~csum ~gso_size ~header ip in
  let plain up n = St.current := dom_fw; N.write_csum up ~csum:Netif.Csum.none ~gso_size:0 ~size:n (fun _ -> n) in
  let ok p = match Lwt.poll p with Some (Ok ()) -> true | _ | (exception _) -> false in
  (* The largest frame, slot by slot. *)
  let nv = netvm (up ()) in
  let whole = ip 65521 in
  let sent = gso nv.up whole in
  let slots = take nv in
  let descriptor_slot gso_size =
    let slot = Bytes.make 12 '\000' in
    Bytes.set_uint8 slot 0 1; Bytes.set_uint16_le slot 2 gso_size; Bytes.set_uint8 slot 4 1;
    Bytes.to_string slot in
  let expected = Array.init 17 (fun k ->
      if k = 1 then descriptor_slot 1448 else begin
        let slot = Bytes.make 12 '\000' in
        Bytes.set_uint16_le slot 6 (if k = 0 then csum_blank lor data_validated lor extra_info lor more_data
                                    else if k < 16 then more_data else 0);
        Bytes.set_uint16_le slot 10 (if k = 0 then 65535 else if k < 16 then 4096 else 4095);
        Bytes.to_string slot
      end) in
  let but_gref_and_id k s =
    if k = 1 then s else String.mapi (fun i c -> if i < 4 || i = 8 || i = 9 then '\000' else c) s in
  let ids_ = List.filter_map (function `Request id -> Some id | `Descriptor -> None) (ids slots) in
  check (Printf.sprintf "frontend: 65,535 bytes in %d slots, as Linux's netfront lays them out" (Array.length slots))
    (ok sent && Array.mapi but_gref_and_id slots = expected
     && List.length (List.sort_uniq compare ids_) = 16 && List.for_all (fun id -> id >= 256) ids_);
  check "frontend: the same bytes read from them as xenvif_tx_build_gops reads them"
    (linux_reads slots = [ Skb (bytes whole, 1448) ]);
  (* NETIF_RSP_NULL is written over whatever the slot had, so that the id
     read with it can be that of a request still out. *)
  answer nv (answers ~stale:0 slots);
  let first = plain nv.up 60 in
  let second = plain nv.up 61 in
  let p = take nv in
  let g = gso nv.up (ip 9000) in
  let slots = take nv in
  answer nv (answers ~stale:(u16 p.(1) 8) slots);
  let busy = List.map (fun n -> ignore (plain nv.up n); u16 (take nv).(0) 8) [ 62; 63 ] in
  check "frontend: a descriptor's NULL answers no request"
    (ok first && ok second && ok g && !raised = 0
     && List.for_all (fun id -> id <> u16 p.(0) 8 && id <> u16 p.(1) 8) busy);
  answer nv (List.map (fun id -> (id, okay)) (u16 p.(0) 8 :: u16 p.(1) 8 :: busy));
  (* Frames the netvm refuses, in any of their slots or all of them, are
     lost, as on a wire. *)
  let hundred each =
    let frame = ref 0 and said = ref [] in
    Logs.set_level (Some Logs.Warning);
    Logs.set_reporter { Logs.report = (fun _ _ ~over k msgf -> said := !frame :: !said; over (); msgf (fun ?header:_ ?tags:_ fmt ->
        Format.ikfprintf (fun _ -> k ()) Format.str_formatter fmt)) };
    for i = 1 to 100 do frame := i; each i done;
    Logs.set_level None;
    List.rev !said in
  let show said = String.concat ", " (List.map string_of_int said) in
  let said = hundred (fun i ->
      ignore (gso nv.up (ip ~salt:i (4200 + 3000 * (i mod 20))));
      let slots = take nv in
      answer nv (answers slots ~stale:i ~status:(fun k ->
          if i mod 3 = 0 then error else if k = Array.length slots - 1 then error else if i mod 3 = 1 then okay else 0xfffe))) in
  check (Printf.sprintf "frontend: 100 frames refused, said of the frames %s, nothing raised" (show said))
    (said = [ 1; 10; 100 ] && !raised = 0);
  (* The same of ordinary ones, in one slot or two, whatever is said that is
     not OKAY (0): ERROR, DROPPED, NULL and what xen/io/netif.h does not
     have. Slots and pages are free again after each. *)
  let peer = netvm (front ~dom:dom_fw ~backend:dom_nv ()) in
  let bad = [| error; 0xfffe; null; 2; 5; 0x7fff; 0x8000 |] in
  let taken = ref 0 in
  let said = hundred (fun i ->
      let sent = plain peer.up (if i mod 2 = 0 then 60 else 3000) in
      let slots = take peer in
      if ok sent then taken := !taken + Array.length slots;
      answer peer (answers slots ~stale:0 ~status:(fun k -> if k = 0 || i mod 3 = 0 then bad.(i mod 7) else okay))) in
  let after = List.init 256 (fun _ -> plain peer.up 60) in
  check (Printf.sprintf "frontend: 100 ordinary frames refused (%d slots), said of the frames %s, %d raised, %d of 256 go out after them"
           !taken (show said) !raised (Array.length (take peer)))
    (!taken = 150 && said = [ 1; 10; 100 ] && !raised = 0 && List.for_all ok after);
  (* What cannot be sent so. *)
  let refuses f = match f () with exception Invalid_argument _ -> true | _ -> false in
  check "frontend: 65,536 bytes, or a segment size of 0, are a mistake"
    (refuses (fun () -> gso nv.up (ip 65522)) && refuses (fun () -> gso ~gso_size:0 nv.up (ip 3000))
     && refuses (fun () -> gso ~gso_size:65536 nv.up (ip 3000)) && Array.length (take nv) = 0);
  let not_so = [ front ~dom:dom_fw ~backend:dom_nv ~peer_gso:true (); front ~send_gso:true ~dom:dom_fw ~backend:dom_nv () ] in
  check "frontend: none to a netvm that does not take them, nor unless told to"
    (N.max_gso_frame nv.up = 65535 && N.max_frame_size nv.up = 1514
     && List.for_all (fun up -> N.max_gso_frame up = 0 && refuses (fun () -> gso up (ip 3000))) not_so);
  (* No more than 128 pages of them are on the ring: the next frame waits
     for its pages, and what comes after it for its turn. *)
  let nv = netvm (up ()) in
  let eight = List.init 8 (fun k -> gso nv.up (ip ~salt:k 65521)) in
  let ninth = gso nv.up (ip ~salt:8 65521) in
  let after = plain nv.up 60 in
  let slots = take nv in
  let grefs = Array.to_list slots |> List.mapi (fun k s -> (k, s)) |> List.filter (fun (k, _) -> k mod 17 <> 1)
              |> List.map (fun (_, s) -> String.sub s 0 4) |> List.sort_uniq compare in
  check (Printf.sprintf "frontend: eight frames of 64 KB in %d slots and %d pages, the ninth waits" (Array.length slots)
           (List.length grefs))
    (List.for_all ok eight && Array.length slots = 8 * 17 && List.length grefs = 128
     && Lwt.is_sleeping ninth && Lwt.is_sleeping after);
  answer nv (answers ~stale:7 (Array.sub slots 0 17));
  let more = take nv in
  check "frontend: one answered, the ninth goes out whole, the frame behind it after it"
    (ok ninth && ok after && Array.length more = 18
     && match linux_reads more with [ Skb (d, 1448); Skb (_, 0) ] -> d = bytes (ip ~salt:8 65521) | _ -> false);
  (* A netvm that is gone: no writer is left waiting for it, and every page
     goes back: 128 with frames it has not answered and one with an ordinary
     one, 256 it was to fill, the two rings. Of the two writers the first
     waits for pages, and the second, of an ordinary frame, for the first:
     that one's frame is lost as on a wire, and not by an exception, which
     ARP's timer, for one, does not catch. *)
  let tenth = gso nv.up (ip 65521) and eleventh = plain nv.up 61 in
  let blocked = Lwt.is_sleeping tenth && Lwt.is_sleeping eleventh in
  let before = (St.cur ()).St.end_access in
  now (N.disconnect nv.up);
  let ended = (St.cur ()).St.end_access - before in
  now (N.disconnect nv.up); (* twice is once *)
  let told p = match Lwt.poll p with x -> x = Some (Error `Disconnected) | exception _ -> false in
  check (Printf.sprintf "frontend: disconnected, whoever waited is told so, %d pages are no longer shared" ended)
    (blocked && told tenth && ok eleventh
     && ended = 128 + 1 + 256 + 2 && (St.cur ()).St.end_access - before = ended && !raised = 0);
  check "frontend: whoever writes after that is told so too, by an error"
    (told (gso nv.up (ip 3000)) && told (plain nv.up 60) && !raised = 0);
  (* The listen loop may be waiting for a free grant reference then, to post
     pages for the netvm to fill: it is not left with those it still gets,
     nor are they posted all the same: a second disconnect would find them
     and take back pages that other devices have shared meanwhile. *)
  let late = up () in
  let gate, free = Lwt.wait () in
  St.free_gate := gate;
  let loop = N.listen_csum late (fun _ ~csum:_ ~gso_size:_ -> Lwt.return_unit) in
  let s = St.cur () in
  let granted = s.St.grant_access and ended = s.St.end_access in
  now (N.disconnect late);
  St.free_gate := Lwt.return_unit;
  Lwt.wakeup free ();
  drain ();
  now (N.disconnect late);
  let granted = s.St.grant_access - granted and ended = s.St.end_access - ended in
  check (Printf.sprintf "frontend: disconnected while it waited for grants: %d pages shared after that, %d taken back with the rings"
           granted ended)
    (granted = 256 && ended = 256 + 2 && Lwt.poll loop = Some (Ok ()) && !raised = 0);
  (* A ring full of ordinary frames: 17 slots have to come free. *)
  let nv = netvm (up ()) in
  let many = List.init 250 (fun _ -> plain nv.up 60) in
  let g = gso nv.up (ip 65521) in
  let slots = take nv in
  let out = Array.length slots in
  answer nv (answers ~stale:0 (Array.sub slots 0 10));
  let still = Lwt.is_sleeping g && Array.length (take nv) = 0 in
  answer nv (answers ~stale:0 (Array.sub slots 10 1));
  let more = take nv in
  check "frontend: 250 ordinary frames out, a frame of 17 slots waits for the eleventh answer"
    (List.for_all ok many && out = 250 && still && ok g && linux_reads more = [ Skb (bytes (ip 65521), 1448) ]);
  (* A frame is on the ring whole or not at all: its writer may be given up
     while it waits (the client that sent it went away), and what the netvm
     then finds is the next frame, not a part of that one before it. [out]
     are the slots it has not answered. *)
  let given_up ~short_of nv out =
    let g = gso nv.up (ip 65521) in
    let waited = Lwt.is_sleeping g in
    Lwt.cancel g;
    drain ();
    let next = plain nv.up 61 in
    let slots = take nv in
    answer nv (answers ~stale:0 (Array.append out slots));
    let after = gso nv.up (ip ~salt:1 65521) in
    let whole = take nv in
    check (Printf.sprintf "frontend: a frame given up for want of %s, and an ordinary one: %d slot; then one of %d slots"
             short_of (Array.length slots) (Array.length whole))
      (waited && ok next && (match linux_reads slots with [ Skb (d, 0) ] -> String.length d = 61 | _ -> false)
       && ok after && linux_reads whole = [ Skb (bytes (ip ~salt:1 65521), 1448) ] && !raised = 0) in
  let nv = netvm (up ()) in
  for _ = 1 to 250 do ignore (plain nv.up 60) done;
  let slots = take nv in
  answer nv (answers ~stale:0 (Array.sub slots 0 10));
  given_up ~short_of:"one slot of 17" nv (Array.sub slots 10 240);
  let nv = netvm (up ()) in
  for _ = 1 to 7 do ignore (gso nv.up (ip 65521)) done;
  ignore (gso nv.up (ip 40000));
  given_up ~short_of:"ten pages of 16" nv (take nv);
  (* The pages of a frame come back one by one, each in an answer of its own:
     whoever waits for 16 of them has them with the last. *)
  let nv = netvm (up ()) in
  for _ = 1 to 8 do ignore (gso nv.up (ip 65521)) done;
  let slots = take nv in
  let g = gso nv.up (ip ~salt:2 65521) in
  let early = ref 0 in
  List.iter (fun a -> if not (Lwt.is_sleeping g) then incr early; answer nv [ a ])
    (answers ~stale:0 (Array.sub slots 0 17));
  check "frontend: a frame's 16 pages back in 17 answers of one slot each, and the frame that waits for them goes out"
    (!early = 0 && ok g && linux_reads (take nv) = [ Skb (bytes (ip ~salt:2 65521), 1448) ]);
  (* Into the netvm's backend that is another of these (core-net-u's, or a
     firewall's), at every size around a page's end. *)
  let up_ = up () in
  St.current := dom_nv;
  let c = connected up_ (now (N.test_back ~accepts_gso_v4:true ~domid:dom_fw ~device_id:!next_vif
                                 ~frontend_mac:(mac "00:16:3e:5e:6c:05") ~mac:(mac "fe:ff:ff:ff:ff:ff") ~mtu:1500
                                 ~front:up_ ~peer_accepts_gso_v4:false ())) in
  listening up_ (fun _ ~csum:_ ~gso_size:_ -> Lwt.return_unit);
  let wrong = ref 0 and n = ref 0 and from = ref 0 in
  List.iter (fun size ->
      incr n;
      let ip = ip ~salt:!n (size - 14) in
      let gso_size = 1 + (!n * 977) land 0xffff and csum = [| Netif.Csum.none; Netif.Csum.validated; Netif.Csum.blank |].(!n mod 3) in
      c.got <- [];
      let p = gso ~csum ~gso_size up_ ip in
      let prod = u32 c.tx 0 in
      let slots = Array.init (prod - !from) (fun k -> Cstruct.to_string c.tx ~off:(64 + 12 * ((!from + k) land 255)) ~len:12) in
      from := prod;
      drain ();
      if not (ok p && linux_reads slots = [ Skb (bytes ip, gso_size) ] && slots.(1) = descriptor_slot gso_size
              && c.got = [ (bytes ip, csum, gso_size) ]) then incr wrong)
    (List.concat_map (fun pages -> List.filter (fun s -> s > 14 && s <= 65535) [ pages * 4096 - 1; pages * 4096; pages * 4096 + 1 ])
       (List.init 17 Fun.id) @ List.init 500 (fun i -> 15 + (i * 7919) mod 65521));
  check (Printf.sprintf "frontend: %d frames of up to 65,535 bytes to a backend that takes them: %d read otherwise" !n !wrong)
    (!wrong = 0 && u32 c.tx 0 = u32 c.tx 8 && !raised = 0);
  Lwt.async_exception_hook := hook

(* The pages such frames are written in, when memory is short for a while: a
   page that could not be had must be to have later, or the frame that needs
   the pool's last waits for good. *)
let pages_when_memory_is_short () =
  let failing = ref 0 and granted = ref 0 in
  let pool = Shared_page_pool.make_whole ~first_id:256 ~pages:128 (fun _ _ ->
      if !failing > 0 then begin decr failing; raise Out_of_memory end;
      incr granted) in
  let failed = ref 0 in
  failing := 1000;
  for _ = 1 to 1000 do
    match Lwt.poll (Shared_page_pool.reserve pool 16) with
    | exception Out_of_memory -> incr failed
    | _ -> ()
  done;
  let all = Lwt.poll (Shared_page_pool.reserve pool 128) in
  check (Printf.sprintf "frontend: %d times no memory for a page, then %d of the 128 pages" !failed !granted)
    (!failed = 1000 && !granted = 128 && all = Some ())

(* What a callback of the uplink sends on the uplink itself (an ARP or ICMP
   reply) has to wait while a client's frame waits for room there. The
   responses that make room are to be taken all the same. *)
let answered_from_the_callback ~name ~send_gso ~peer_gso ~fill ~writer () =
  let up = front ~send_gso ~peer_gso ~dom:dom_fw ~backend:dom_nv () in
  let handled = ref 0 in
  let nv = netvm up ~callback:(fun _ ~csum:_ ~gso_size:_ ->
      N.write_csum up ~csum:Netif.Csum.none ~gso_size:0 ~size:42 (fun _ -> 42) >>= fun _ ->
      incr handled; Lwt.return_unit) in
  drain ();
  St.current := dom_nv;
  let bk = now (N.test_back ~domid:dom_fw ~device_id:!next_vif ~frontend_mac:(mac "00:16:3e:5e:6c:05")
                  ~mac:(mac "fe:ff:ff:ff:ff:ff") ~mtu:1500 ~front:up ~peer_accepts_gso_v4:false ()) in
  drain ();
  St.current := dom_fw;
  fill up;
  let blocked = writer up in
  let waits = Lwt.is_sleeping blocked in
  (* one frame for the uplink, and the answers after it *)
  St.current := dom_nv;
  ignore (N.write_csum bk ~csum:Netif.Csum.none ~gso_size:0 ~size:42 (fun _ -> 42));
  drain ();
  let slots = take nv in
  answer nv (answers ~stale:0 slots);
  let slots' = take nv in
  answer nv (answers ~stale:0 slots');
  wake nv;
  check (Printf.sprintf "%s: %d slots answered, then %d more; the reply %s" name (Array.length slots) (Array.length slots')
           (if !handled = 1 then "went out" else "NEVER WENT OUT"))
    (waits && not (Lwt.is_sleeping blocked) && !handled = 1)

(* Frames the caller does not take in (listen_csum's [accept]): each of their
   slots is answered as a refused frame's, nothing is copied, handed up or
   logged, and no buffer made. It is asked for every frame, so that one may
   pass right behind one that does not. *)
let not_accepted () =
  let asked = ref 0 and takes = ref (fun _ -> false) in
  let c = client ~accept:(fun () -> incr asked; !takes !asked) () in
  let one = frame ~first:1514 ~extra:[] [] and three = frame [ (0, 4096); (100, 2000) ]
  and most = frame (List.init 15 (fun _ -> (0, 4096)) @ [ (7, 4029) ]) in
  (* the frames in one push, and whether the answers are right for those [taken] *)
  let sent ~taken frames =
    let at = c.prod in
    ignore (send c (List.concat frames));
    let slots = List.concat (List.mapi (fun i f -> List.map (fun s -> (s, taken (i + 1))) f) frames) in
    responses c = List.mapi (fun k (s, taken) -> match s with
        | Request _ -> ((at + k) land 255, if taken then okay else error)
        | Descriptor _ -> (-1, null)) slots in
  let copies = !Netif.Totals.grant_copies and wrong = ref 0 and made = ref 0 in
  let said = logged (fun () ->
      made := fst (Buffers.made (fun () ->
          for _ = 1 to 100 do
            List.iter (fun f -> if not (sent ~taken:(fun _ -> false) [ f ]) then incr wrong) [ one; three; most ]
          done))) in
  check (Printf.sprintf "backend: 300 frames that are not accepted, asked %d times: %d answered otherwise, %d handed up, \
                         %d pieces copied, %d buffers, %d log lines"
           !asked !wrong (List.length c.got) (!Netif.Totals.grant_copies - copies) !made (List.length said))
    (!asked = 300 && !wrong = 0 && c.got = [] && !Netif.Totals.grant_copies = copies && !made = 0 && said = []);
  let every_second n = n land 1 = 0 in
  takes := every_second;
  let wrong = ref 0 in
  for _ = 1 to 100 do
    asked := 0;
    c.got <- [];
    let ok = sent ~taken:every_second [ one; three; three; one; three; most ] in
    let blank = Netif.Csum.blank in
    if not (ok && List.rev c.got = [ (content three, blank, 1460); (content one, blank, 0); (content most, blank, 1460) ])
    then incr wrong
  done;
  check (Printf.sprintf "backend: 100 pushes of six frames, every second one accepted: %d answered or handed up otherwise" !wrong)
    (!wrong = 0)

(* Memory enough, but no 64 KB in one piece: that frame is lost, the frames
   before and behind it are not, and the client is served on. *)
let no_buffer () =
  let c = client () in
  let one = frame ~first:1514 ~extra:[] [] and most = frame (List.init 15 (fun _ -> (0, 4096)) @ [ (7, 4029) ]) in
  let refused = ref 0 and wrong = ref 0 in
  Xen_os.Memory.refuse := (fun n -> n > 4096 && (incr refused; true));
  let said = logged (fun () ->
      for _ = 1 to 100 do
        c.got <- [];
        ignore (send c (one @ most @ one));
        ignore (responses c);
        let it = (content one, Netif.Csum.blank, 0) in
        if List.rev c.got <> [ it; it ] || unanswered c > 0 then incr wrong
      done) in
  Xen_os.Memory.refuse := (fun _ -> false);
  check (Printf.sprintf "backend: a frame of 64 KB without a buffer between two of 1514 bytes, 100 times: %d buffers refused, \
                         %d times not as it should be, %d log lines" !refused !wrong (List.length said))
    (!refused = 100 && !wrong = 0 && List.length said = 3);
  c.got <- [];
  ignore (send c most);
  ignore (responses c);
  check "backend: with memory again it is handed up" (c.got = [ (content most, Netif.Csum.blank, 1460) ])

(* The same with no page to copy a frame into. The pages are kept once they are
   made, so that this comes before any other frame. *)
let no_page () =
  let c = client () in
  let one = frame ~first:1514 ~extra:[] [] in
  let wrong = ref 0 in
  Xen_os.Memory.refuse_page := (fun () -> true);
  let said = logged (fun () ->
      for _ = 1 to 100 do
        (match ignore (send c one); ignore (responses c) with
         | () -> if c.got <> [] || unanswered c > 0 then incr wrong
         | exception _ -> incr wrong)
      done) in
  Xen_os.Memory.refuse_page := (fun () -> false);
  check (Printf.sprintf "backend: 100 frames without a page to copy into: %d not answered or handed up, %d log lines"
           !wrong (List.length said)) (!wrong = 0 && List.length said = 3);
  c.got <- [];
  (try ignore (send c one); ignore (responses c) with _ -> ());
  check "backend: with memory again the next is handed up" (c.got = [ (content one, Netif.Csum.blank, 0) ])

let () =
  Logs.set_level None;
  no_page ();
  (* A frame dropped for what its slots say: every slot it took is answered,
     in their order, the descriptor's with NULL, as Linux's netback does
     (xenvif_tx_err). A slot left unanswered is lost to the client for
     good. *)
  let c = client () in
  ignore (send c malformed);
  let r = responses c in
  check (Printf.sprintf "a malformed GSO frame: its four slots answered (%s)" (show r))
    (r = [ (0, error); (-1, null); (2, error); (3, error) ] && unanswered c = 0);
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
  without_the_feature ();
  sender ();
  pages_when_memory_is_short ();
  not_accepted ();
  no_buffer ();
  let plain up = N.write_csum up ~csum:Netif.Csum.none ~gso_size:0 ~size:60 (fun _ -> 60) in
  answered_from_the_callback ~name:"an uplink's reply while its ring is full" ~send_gso:true ~peer_gso:false
    ~fill:(fun up -> for _ = 1 to 256 do ignore (plain up) done) ~writer:plain ();
  let gso up =
    N.write_gso up ~csum:Netif.Csum.blank ~gso_size:1448 ~header:(Cstruct.create 14) (Cstruct.create 65521) in
  answered_from_the_callback ~name:"an uplink's reply while eight GSO frames are out and one waits" ~send_gso:true
    ~peer_gso:true ~fill:(fun up -> for _ = 1 to 8 do ignore (gso up) done) ~writer:gso ();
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
  (* [n] full pages and one of [last] bytes *)
  let long n last =
    ((raw 0 0 (1 lor 4 lor 8) 4096, page) :: (raw 1 1448 1 0, "") :: List.init (n - 1) (fun _ -> (raw 0 0 4 4096, page)))
    @ [ (raw 0 0 0 last, String.make last 'x') ] in
  (* An uplink, how many frames its listener was handed, and what the netvm
     writes to it. *)
  let uplink ?in_place ?accept () =
    let cl = front ~dom:dom_cl ~backend:dom_fw () in
    St.current := dom_fw;
    let fc = now (N.test_back ~domid:dom_cl ~device_id:!next_vif ~frontend_mac:(mac "00:16:3e:5e:6c:14")
                    ~mac:(mac "fe:ff:ff:ff:ff:ff") ~mtu:1500 ~front:cl ~peer_accepts_gso_v4:true ()) in
    let delivered = ref 0 in
    St.current := dom_cl;
    ignore (N.listen_csum ?in_place ?accept cl (fun _ ~csum:_ ~gso_size:_ -> fail_if_told (); incr delivered; Lwt.return_unit));
    drain ();
    let write ?stray f = St.current := dom_fw; let ok = N.test_rx_write_raw ?stray fc f in drain (); ok in
    (cl, delivered, write) in
  let try_bad ?(whole = whole) ?in_place name bad =
    let cl, delivered, write = uplink ?in_place () in
    let pages0 = N.test_rx_pages cl in
    let taken = ref 0 in
    let said = logged (fun () -> for _ = 1 to 300 do if write bad then incr taken done) in
    check (Printf.sprintf "frontend: 300 frames %s: %d taken, %d of %d pages left, %d handed up, %d log lines" name
             !taken (N.test_rx_pages cl) pages0 !delivered (List.length said))
      (!taken = 300 && N.test_rx_pages cl = pages0 && !delivered = 0 && List.length said = 3);
    (* a listener's callback that fails is not lost among them *)
    failing := true;
    let said = logged (fun () -> for _ = 1 to 300 do ignore (write whole) done) in
    failing := false;
    check (Printf.sprintf "frontend: then 300 callbacks fail: %d log lines, the last %s" (List.length said)
             (match said with s :: _ -> s | [] -> "none"))
      (List.length said = 3 && !delivered = 0 && N.test_rx_pages cl = pages0);
    let ok = write whole in
    check "frontend: a whole one after them is handed up, its pages back"
      (ok && !delivered = 1 && N.test_rx_pages cl = pages0) in
  try_bad "with an error in their last page" (frame (raw 0 0 0 error, ""));
  try_bad "whose last piece runs past its page" (frame (raw 0 4000 0 100, String.make 96 'x'));
  (* A piece said to begin past its page: its slot has a page of ours behind
     it like any other, and the frame without it is not the one that was
     sent. *)
  try_bad "whose last piece begins past its page" (frame (raw 0 4097 0 100, ""));
  try_bad "whose first piece begins past its page"
    ((raw 0 4097 (1 lor 4 lor 8) 100, "") :: List.tl (frame (raw 0 0 0 100, String.make 100 'x')));
  try_bad "of one piece that begins past its page" [ (raw 0 4097 1 100, "") ];
  try_bad ~in_place:true "of one piece that begins past its page, read in place" [ (raw 0 4097 1 100, "") ];
  (* The most a frame can be is an IPv4 packet of 65,535 bytes and the
     Ethernet header; the pieces of a longer one are not put together. *)
  try_bad ~whole:(long 16 13) "of 65,550 bytes" (long 16 14);
  try_bad "of 256 pieces of 32,767 bytes each"
    (List.init 256 (fun i -> (raw 0 0 (if i < 255 then 4 else 0) 32767, "")));
  (* Answers to requests there are not. Each costs the netvm a slot of the
     ring for good, so there are only 30 of them. *)
  List.iter (fun (name, in_place, bad) ->
      let _, delivered, write = uplink ~in_place () in
      let taken = ref 0 in
      let said = logged (fun () -> for _ = 1 to 30 do if write ~stray:true bad then incr taken done) in
      check (Printf.sprintf "frontend: 30 answers with an id nobody gave, %s: %d taken, %d handed up, %d log lines" name
               !taken !delivered (List.length said))
        (!taken = 30 && !delivered = 0 && List.length said = 2))
    [ ("read in place", true, [ (raw 0 0 1 100, "") ]); ("copied", false, [ (raw 0 0 1 100, "") ]);
      ("with an error", false, [ (raw 0 0 1 error, "") ]) ];
  (* A descriptor announced and not there: the frame is taken without it. *)
  let _, delivered, write = uplink () in
  let said = logged (fun () -> for _ = 1 to 300 do ignore (write [ (raw 0 0 (1 lor 8) 100, String.make 100 'x') ]) done) in
  check (Printf.sprintf "frontend: 300 frames without the descriptor they announce: %d handed up, %d log lines"
           !delivered (List.length said))
    (!delivered = 300 && said = []);
  (* Those the caller does not take in: no buffer, and their pages back. *)
  List.iter (fun (name, in_place) ->
      let asked = ref 0 and takes = ref false in
      let cl, delivered, write = uplink ~in_place ~accept:(fun () -> incr asked; !takes) () in
      let pages0 = N.test_rx_pages cl and one = [ (raw 0 0 1 1514, String.make 1514 'x') ] in
      let taken = ref 0 and made = ref 0 in
      let said = logged (fun () ->
          made := fst (Buffers.made ~dom:dom_cl (fun () ->
              for _ = 1 to 150 do List.iter (fun f -> if write f then incr taken) [ whole; one ] done))) in
      check (Printf.sprintf "frontend: 300 frames that are not accepted, %s, asked %d times: %d taken, %d of %d pages left, \
                             %d handed up, %d buffers, %d log lines"
               name !asked !taken (N.test_rx_pages cl) pages0 !delivered !made (List.length said))
        (!asked = 300 && !taken = 300 && N.test_rx_pages cl = pages0 && !delivered = 0 && !made = 0 && said = []);
      takes := true;
      let ok = write whole && write one in
      check (Printf.sprintf "frontend: then two that are: %d handed up" !delivered)
        (ok && !delivered = 2 && N.test_rx_pages cl = pages0))
    [ ("read in place", true); ("copied", false) ];
  (* Those there is no buffer for: their pages go back all the same. *)
  let cl, delivered, write = uplink () in
  let pages0 = N.test_rx_pages cl and refused = ref 0 and taken = ref 0 in
  Xen_os.Memory.refuse := (fun _ -> incr refused; true);
  let said = logged (fun () -> for _ = 1 to 300 do if write whole then incr taken done) in
  Xen_os.Memory.refuse := (fun _ -> false);
  check (Printf.sprintf "frontend: 300 frames without a buffer: %d refused, %d taken, %d of %d pages left, %d handed up, %d log lines"
           !refused !taken (N.test_rx_pages cl) pages0 !delivered (List.length said))
    (!refused = 300 && !taken = 300 && N.test_rx_pages cl = pages0 && !delivered = 0 && List.length said = 3);
  let ok = write whole in
  check (Printf.sprintf "frontend: with memory again: %d handed up" !delivered)
    (ok && !delivered = 1 && N.test_rx_pages cl = pages0);
  let c = client () in
  failing := true;
  let said = logged (fun () -> for _ = 1 to 300 do ignore (send c [ Request { page = 0; offset = 0; size = 100; flags = 0 } ]) done) in
  failing := false;
  check (Printf.sprintf "backend: 300 callbacks fail: %d log lines" (List.length said)) (List.length said = 3);
  exit (if !failures = 0 then 0 else 1)
