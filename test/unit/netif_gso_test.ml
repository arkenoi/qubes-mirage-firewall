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

let client ?(gso = true) () =
  let dev = front ~dom:dom_cl ~backend:dom_fw in
  St.current := dom_fw;
  let fc = now (N.test_back ~accepts_gso_v4:gso ~domid:dom_cl ~device_id:!next_vif
                  ~frontend_mac:(mac "00:16:3e:5e:6c:14") ~mac:(mac "fe:ff:ff:ff:ff:ff") ~mtu:1500
                  ~front:dev ~peer_accepts_gso_v4:false ()) in
  let c = { dev; tx = N.test_tx_sring dev; prod = 0; seen = 0; got = [] } in
  ignore (N.listen_csum fc (fun f ~csum ~gso_size ->
      c.got <- (Cstruct.to_string f, csum, gso_size) :: c.got;
      Lwt.return_unit));
  drain ();
  c

(* One granted page a slot of a frame, its bytes telling the page and the
   place. *)
let pages = Array.init 32 (fun k ->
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

let send c slots =
  List.iter (fun s ->
      let slot = Cstruct.sub c.tx (64 + 12 * (c.prod land 255)) 12 in
      (match s with
       | Request { page; offset; size; flags } ->
         set_u32 slot 0 (fst pages.(page)); Cstruct.LE.set_uint16 slot 4 offset; Cstruct.LE.set_uint16 slot 6 flags;
         Cstruct.LE.set_uint16 slot 8 (c.prod land 255); Cstruct.LE.set_uint16 slot 10 size
       | Descriptor { typ; flags; gso_size; gso_type } ->
         (* the last four bytes stay as an earlier request left them *)
         Cstruct.set_uint8 slot 0 typ; Cstruct.set_uint8 slot 1 flags; Cstruct.LE.set_uint16 slot 2 gso_size;
         Cstruct.set_uint8 slot 4 gso_type; Cstruct.set_uint8 slot 5 0; Cstruct.LE.set_uint16 slot 6 0);
      c.prod <- c.prod + 1) slots;
  set_u32 c.tx 0 c.prod;
  St.current := dom_cl;
  N.test_notify c.dev;
  drain ()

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

let () =
  Logs.set_level None;
  (* A frame dropped for what its slots say: every slot it took is answered,
     the descriptor's with NULL, as Linux's netback does (xenvif_tx_err). A
     slot left unanswered is lost to the client for good. *)
  let c = client () in
  send c malformed;
  let r = responses c in
  check (Printf.sprintf "a malformed GSO frame: its four slots answered (%s)" (show r))
    (List.sort compare r = [ (-1, null); (0, error); (2, error); (3, error) ] && unanswered c = 0);
  let sent = ref 0 in
  while !sent < 256 && 256 - unanswered c >= 4 do send c malformed; incr sent done;
  check (Printf.sprintf "256 malformed GSO frames: %d sent, %d slots never answered" !sent (unanswered c))
    (!sent = 256 && unanswered c = 0);
  check "nothing of them handed up" (c.got = []);
  (* A frame of more fragments than a batch copies at once. *)
  let c = client () in
  let n = 65 in
  send c (List.concat (List.init n (fun i ->
      let flags = if i < n - 1 then more_data else 0 in
      if i = 0 then
        [ Request { page = 0; offset = 0; size = 100 * n; flags = flags lor csum_blank lor data_validated lor extra_info };
          descriptor 1460 ]
      else [ Request { page = 0; offset = 0; size = 100; flags } ])));
  let r = responses c in
  check (Printf.sprintf "a GSO frame of %d requests: %d slots, %d answered, %d with an error" n c.prod
           (List.length r) (List.length (List.filter (fun (_, st) -> st = error) r)))
    (List.length r = n + 1 && unanswered c = 0 && c.got = []);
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
