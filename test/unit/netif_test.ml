(* mirage-net-xen, as patched in duniverse/, at the level of one vif over
   the simulated Xen: when a frontend's refill notifies its backend; what a
   backend's write without Lwt does to the ring; what a peer that breaks
   the ring protocol gets; which MTU a peer may set. *)

module N = Dispatcher.Netif
module St = Xen_os.Stats

let failures = ref 0
let check name ok =
  Printf.printf "%s %s\n%!" (if ok then "PASS" else "FAIL") name;
  if not ok then incr failures

let mac = Macaddr.of_string_exn
let get buf off = Int32.to_int (Cstruct.LE.get_uint32 buf off) land 0xffff_ffff
let put buf off v = Cstruct.LE.set_uint32 buf off (Int32.of_int (v land 0xffff_ffff))
let now p = match Lwt.poll p with Some x -> x | None -> failwith "blocked"

let dom_nv = 0 and dom_fw = 1 and dom_cl = 2
let next_vif = ref 0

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

(* Log lines at level Error, counted *)
let errors = ref 0

(* a frontend in [dom] whose backend is [backend] *)
let front ~dom ~backend =
  St.current := dom;
  incr next_vif;
  now (N.test_front ~vif_id:!next_vif ~backend_id:backend ~mac:(mac "00:16:3e:5e:6c:05")
         ~mtu:1500 ~peer_accepts_gso_v4:false ())

(* The uplink's first refill, its 256 requests, with the netvm's req_event
   set beforehand to [req_event]: the notifications it sends. *)
let refill_notifies req_event =
  let fu = front ~dom:dom_fw ~backend:dom_nv in
  let sring = N.test_rx_sring fu in
  put sring 4 req_event;
  let before = !Netif.Totals.notifications in
  St.current := dom_fw;
  now (N.test_post_receive fu);
  assert (get sring 0 = 256);
  !Netif.Totals.notifications - before

(* a client vif: its frontend, the firewall's backend *)
let client () =
  let cl = front ~dom:dom_cl ~backend:dom_fw in
  St.current := dom_fw;
  let fc = now (N.test_back ~domid:dom_cl ~device_id:!next_vif ~frontend_mac:(mac "00:16:3e:5e:6c:14")
                  ~mac:(mac "fe:ff:ff:ff:ff:ff") ~mtu:1500 ~front:cl ~peer_accepts_gso_v4:false ()) in
  cl, fc

let write ?(fill = fun b -> Cstruct.memset b 0x55; 60) fc =
  St.current := dom_fw;
  match Lwt.state (N.write fc ~size:60 fill) with
  | Lwt.Return (Ok ()) -> `Ok
  | Lwt.Return (Error `Disconnected) -> `Disconnected
  | Lwt.Return (Error _) -> `Error
  | Lwt.Fail e -> `Exn (Printexc.to_string e)
  | Lwt.Sleep -> `Pending

let show = function
  | `Ok -> "Ok" | `Disconnected -> "Disconnected" | `Error -> "another error"
  | `Exn e -> "exception " ^ e | `Pending -> "pending"

let () =
  Logs.set_level (Some Logs.Error);
  let report = Logs.format_reporter () in
  Logs.set_reporter { Logs.report = fun src level ~over k msgf ->
      if level = Logs.Error then incr errors;
      report.Logs.report src level ~over k msgf };
  (* req_event within the requests pushed: the usual notification *)
  check "refill: the backend armed for the first request pushed, one notification"
    (refill_notifies 1 = 1);
  (* The backend took this very push between our store of req_prod and our
     load of req_event, and re-armed for the next one: by ring.h no
     notification is due, but a backend that banked the requests in its
     listen loop may have a writer waiting for exactly those. *)
  check "refill: the backend consumed this push and armed for the next, one notification"
    (refill_notifies 257 = 1);
  check "refill: req_event beyond that, none" (refill_notifies 258 = 0);
  (* A client backend's write without Lwt takes the receive requests the
     client posted, and must not re-arm req_event while doing so: nobody
     waits for them (only frames in the client's queue do, and then their
     task arms it), and arming makes the client notify us of every refill. *)
  let cl = front ~dom:dom_cl ~backend:dom_fw in
  St.current := dom_fw;
  let fc = now (N.test_back ~domid:dom_cl ~device_id:0 ~frontend_mac:(mac "00:16:3e:5e:6c:14")
                  ~mac:(mac "fe:ff:ff:ff:ff:ff") ~mtu:1500 ~front:cl ~peer_accepts_gso_v4:false ()) in
  St.current := dom_cl;
  now (N.test_post_receive cl);
  let sring = N.test_rx_sring cl in
  let armed = get sring 4 in
  St.current := dom_fw;
  let w = N.write fc ~size:60 (fun b -> Cstruct.memset b 0x55; 60) in
  check "syncwrite: the frame goes out at once, answered"
    (Lwt.state w = Lwt.Return (Ok ()) && get sring 8 = 1);
  check (Printf.sprintf "syncwrite: req_event left alone (%d, was %d)" (get sring 4) armed)
    (get sring 4 = armed);
  (* A client that breaks the ring protocol and then sends no event: the
     firewall's next write finds it. The device is closed, the write fails
     as for a closed device, and so do the ones after it. *)
  let broken () =
    let cl, fc = client () in
    let switch = N.test_teardown_switch fc in
    let teardowns = ref 0 in
    Lwt_switch.add_hook (Some switch) (fun () -> incr teardowns; Lwt.return_unit);
    let listening = N.listen fc ~header_size:14 (fun _ -> Lwt.return_unit) in
    drain ();
    St.current := dom_cl;
    N.test_overrun_rx cl 600;
    cl, fc, switch, teardowns, listening in
  let errors0 = !errors in
  let _, fc, switch, teardowns, _ = broken () in
  let device_id = !next_vif in
  check "a vif is not held back before its ring breaks"
    (not (N.test_broken_vif ~domid:dom_cl ~device_id));
  let first = write fc in
  let rest = List.init 4 (fun _ -> write fc) in
  check (Printf.sprintf "broken ring, found by a write: Disconnected (%s), the device closed (%b)"
           (show first) (N.test_closed fc))
    (first = `Disconnected && N.test_closed fc);
  check "broken ring, found by a write: the writes after it Disconnected"
    (List.for_all (( = ) `Disconnected) rest);
  check (Printf.sprintf "broken ring, found by a write: torn down once (%d), logged once (%d)"
           !teardowns (!errors - errors0))
    (not (Lwt_switch.is_on switch) && !teardowns = 1 && !errors - errors0 = 1);
  check "broken ring: the vif is held back until its frontend leaves Connected"
    (N.test_broken_vif ~domid:dom_cl ~device_id);
  (* the firewall's writes to that client, from now until the teardown has
     removed it: one log line, not one a packet *)
  let eth = now (Dispatcher.Eth.connect fc) in
  let iface = new Dispatcher.client_iface eth fc ~domid:dom_cl
    ~gateway_ip:(Ipaddr.V4.of_string_exn "10.137.0.5") ~client_ip:(Ipaddr.V4.of_string_exn "10.137.0.20")
    (mac "00:16:3e:5e:6c:14") in
  let errors0 = !errors in
  for _ = 1 to 100 do now (iface#writev ~size:60 `IPv4 (fun b -> Cstruct.memset b 0; 60)) done;
  check (Printf.sprintf "client_iface: 100 failed sends, %d log lines" (!errors - errors0))
    (!errors - errors0 = 1);
  (* found by the listen loop, on the client's next event *)
  let cl, fc, switch, teardowns, listening = broken () in
  N.test_notify cl;
  drain ();
  check "broken ring, found by listen: listen ends, the device closed"
    (Lwt.state listening = Lwt.Return (Ok ()) && N.test_closed fc && write fc = `Disconnected);
  check (Printf.sprintf "broken ring, found by listen: torn down once (%d)" !teardowns)
    (not (Lwt_switch.is_on switch) && !teardowns = 1);
  (* checksum flags on the wire, spelt as io/netif.h and Linux spell them:
     on the receive ring data_validated is bit 0 and csum_blank bit 1, on
     the transmit ring the other way round; blank always goes with
     data_validated; and each end hands its listener the same Netif.Csum
     the other end wrote *)
  let flags_seen = ref [] in
  let wire = ref [] in
  let csum_pair () =
    St.current := dom_cl;
    incr next_vif;
    let cl = now (N.test_front ~vif_id:!next_vif ~backend_id:dom_fw ~mac:(mac "00:16:3e:5e:6c:05")
                    ~mtu:1500 ~peer_accepts_gso_v4:false ~peer_takes_csum_blank:true ()) in
    St.current := dom_fw;
    let fc = now (N.test_back ~domid:dom_cl ~device_id:!next_vif ~frontend_mac:(mac "00:16:3e:5e:6c:14")
                    ~mac:(mac "fe:ff:ff:ff:ff:ff") ~mtu:1500 ~front:cl ~peer_accepts_gso_v4:false
                    ~peer_takes_csum_blank:true ()) in
    St.current := dom_cl;
    ignore (N.listen_csum cl (fun _ ~csum ~gso_size:_ -> flags_seen := ("rx", csum) :: !flags_seen; Lwt.return_unit));
    St.current := dom_fw;
    ignore (N.listen_csum fc (fun _ ~csum ~gso_size:_ -> flags_seen := ("tx", csum) :: !flags_seen; Lwt.return_unit));
    drain ();
    cl, fc in
  List.iter (fun c ->
      let cl, fc = csum_pair () in
      (* the firewall's backend to the client: a receive response *)
      St.current := dom_fw;
      ignore (N.write_csum fc ~csum:c ~gso_size:0 ~size:60 (fun b -> Cstruct.memset b 0x55; 60));
      let rx_flags = Cstruct.LE.get_uint16 (N.test_rx_sring cl) (64 + 4) in
      drain ();
      (* the client's frontend to the firewall: a transmit request *)
      St.current := dom_cl;
      ignore (N.write_csum cl ~csum:c ~gso_size:0 ~size:60 (fun b -> Cstruct.memset b 0x55; 60));
      let tx_flags = Cstruct.LE.get_uint16 (N.test_tx_sring cl) (64 + 6) in
      drain ();
      wire := (c, rx_flags, tx_flags) :: !wire)
    [ Netif.Csum.none; Netif.Csum.validated; Netif.Csum.blank ];
  let want = [ (Netif.Csum.none, 0, 0); (Netif.Csum.validated, 1, 2); (Netif.Csum.blank, 3, 3) ] in
  check (Printf.sprintf "checksum flags on the wire: %s"
           (String.concat ", " (List.rev_map (fun (c, r, t) -> Printf.sprintf "%d: rx %d tx %d" c r t) !wire)))
    (List.rev !wire = want);
  check "checksum flags: each listener gets what the other end wrote"
    (List.rev !flags_seen = [ ("rx", 0); ("tx", 0); ("rx", 1); ("tx", 1); ("rx", 2); ("tx", 2) ]);
  (* a blank checksum only to a peer that takes it *)
  let _, fc = client () in
  St.current := dom_fw;
  check "checksum flags: blank refused for a peer that does not take it"
    (match N.write_csum fc ~csum:Netif.Csum.blank ~gso_size:0 ~size:60 (fun _ -> 60) with
     | exception Invalid_argument _ -> true | _ -> false);
  check "checksum flags: a peer takes blank only with feature-ipv6-csum-offload and without feature-no-csum-offload"
    (N.test_takes_blank ~no_csum_offload:false ~ipv6_csum_offload:true
     && not (N.test_takes_blank ~no_csum_offload:false ~ipv6_csum_offload:false)
     && not (N.test_takes_blank ~no_csum_offload:true ~ipv6_csum_offload:true)
     && not (N.test_takes_blank ~no_csum_offload:true ~ipv6_csum_offload:false));
  (* grant copies in batches. A client vif whose frontend takes 16 frames:
     requests posted, [k] frames written in one drain. *)
  let calls () = St.per_dom.(dom_fw).St.gnt_copy_calls in
  let got = ref [] in
  let batch_pair ?(gso = false) () =
    let cl, fc =
      if not gso then client ()
      else begin
        let cl = front ~dom:dom_cl ~backend:dom_fw in
        St.current := dom_fw;
        cl, now (N.test_back ~domid:dom_cl ~device_id:!next_vif ~frontend_mac:(mac "00:16:3e:5e:6c:14")
                   ~mac:(mac "fe:ff:ff:ff:ff:ff") ~mtu:1500 ~front:cl ~peer_accepts_gso_v4:true ())
      end in
    got := [];
    St.current := dom_cl;
    ignore (N.listen cl ~header_size:14 (fun f -> got := Cstruct.to_string f :: !got; Lwt.return_unit));
    St.current := dom_fw;
    ignore (N.listen fc ~header_size:14 (fun _ -> Lwt.return_unit));
    drain ();
    cl, fc in
  let frame n c = String.make n c in
  let write_s fc s =
    St.current := dom_fw;
    ignore (N.write fc ~size:(String.length s) (fun b -> Cstruct.blit_from_string s 0 b 0 (String.length s); String.length s)) in
  (* the receive ring's responses: (id, status) of slot i *)
  let rx_resp cl i = let r = N.test_rx_sring cl in
    (Cstruct.LE.get_uint16 r (64 + 8 * i), Cstruct.LE.get_uint16 r (64 + 8 * i + 6)) in
  let rx_req_gref cl i = Int32.to_int (Cstruct.LE.get_uint32 (N.test_rx_sring cl) (64 + 8 * i + 4)) in
  (* five frames in a drain: one hypercall; the third one's copy fails:
     that frame alone is answered with an error, the rest arrive *)
  let cl, fc = batch_pair () in
  let c0 = calls () in
  let rsp_prod0 = get (N.test_rx_sring cl) 8 in
  N.test_drain (fun () ->
      List.iteri (fun i c -> write_s fc (frame 60 c);
                   if i = 0 then St.fail_gref := rx_req_gref cl (rsp_prod0 + 2)) [ 'a'; 'b'; 'c'; 'd'; 'e' ];
      check "batch: nothing pushed while the drain runs" (get (N.test_rx_sring cl) 8 = rsp_prod0));
  St.fail_gref := -1;
  let statuses = List.init 5 (fun i -> snd (rx_resp cl (rsp_prod0 + i))) in
  check (Printf.sprintf "batch: five frames, one hypercall (%d), pushed at the end of the drain" (calls () - c0))
    (calls () - c0 = 1 && get (N.test_rx_sring cl) 8 = rsp_prod0 + 5);
  check (Printf.sprintf "batch: the failed copy's frame alone is an error (%s)"
           (String.concat " " (List.map string_of_int statuses)))
    (statuses = [ 60; 60; 0xffff; 60; 60 ]);
  drain ();
  check (Printf.sprintf "batch: the client gets the other four, in order (%s)"
           (String.concat "" (List.rev_map (fun s -> String.sub s 0 1) !got)))
    (List.rev_map (fun s -> String.sub s 0 1) !got = [ "a"; "b"; "d"; "e" ]);
  (* at most 16 frames wait: twenty in a drain, two hypercalls *)
  let cl20, fc20 = batch_pair () in
  let c0 = calls () in
  N.test_drain (fun () -> for _ = 1 to 20 do write_s fc20 (frame 60 'z') done);
  drain ();
  check (Printf.sprintf "batch: twenty frames in a drain, at most 16 waiting: %d hypercalls" (calls () - c0))
    (calls () - c0 = 2 && List.length !got = 20);
  ignore cl20;
  (* outside a drain a frame goes at once *)
  let c0 = calls () in
  write_s fc (frame 60 'f');
  check "batch: a frame outside a drain is copied and pushed at once"
    (calls () - c0 = 1 && get (N.test_rx_sring cl) 8 = rsp_prod0 + 6);
  (* a client that has posted no receive request yet: a frame waits for it,
     as long as its writer made it and not as long as it announced; one that
     its writer could not make does not. Once the device is closed, nothing
     is held for it, and nothing more is taken. *)
  let held () = !Netif.Totals.waiting in
  let cl, fc = client () in
  let write_n c ~size len =
    St.current := dom_fw;
    match Lwt.state (N.write fc ~size (fun b -> Cstruct.memset b (Char.code c); len)) with
    | Lwt.Return (Ok ()) -> true
    | Lwt.Return (Error _) | Lwt.Fail _ | Lwt.Sleep -> false in
  let before = held () in
  let ok = List.map (fun (c, size, len, ok) -> write_n c ~size len = ok)
      [ ('a', 1514, 60, true); ('b', 9000, 5000, true); ('c', 60, 0, true); ('d', 60, 61, false); ('e', 8192, 8192, true); ('f', 60, 60, true) ] in
  check "waiting: nobody waits to write for a client that has posted nothing" (List.for_all Fun.id ok && held () > before);
  drain ();
  got := [];
  St.current := dom_cl;
  ignore (N.listen cl ~header_size:14 (fun f -> got := Cstruct.to_string f :: !got; Lwt.return_unit));
  drain ();
  check (Printf.sprintf "waiting: it gets the frames in order, as long as they are (%s)"
           (String.concat " " (List.rev_map (fun s -> Printf.sprintf "%c:%d" s.[0] (String.length s)) !got)))
    (List.rev !got = [ frame 60 'a'; frame 5000 'b'; frame 8192 'e'; frame 60 'f' ] && held () = before);
  (* the client has posted its requests, and the event is still on its way:
     what waits goes with the next write, whose writer has nothing to send *)
  let cl, fc = client () in
  got := [];
  write_s fc (frame 60 'x');
  St.current := dom_cl;
  ignore (N.listen cl ~header_size:14 (fun f -> got := Cstruct.to_string f :: !got; Lwt.return_unit));
  let still = held () > before in
  let none = show (write ~fill:(fun _ -> 0) fc) in
  let gone = held () = before && get (N.test_rx_sring cl) 8 = 2 in
  write_s fc (frame 60 'y');
  drain ();
  check (Printf.sprintf "waiting: a writer with nothing to send comes behind one that waits (%s)" none)
    (still && none = "Ok" && gone && !got = [ frame 60 'y'; frame 60 'x' ]);
  let _, fc = client () in
  write_s fc (frame 60 'x');
  let waited = held () > before in
  N.test_close fc;
  let left = held () in
  write_s fc (frame 60 'y');
  check "waiting: nothing is held for a device that is closed" (waited && left = before && held () = before);
  (* a device closed before the batch runs: its ring is left alone *)
  let cl, fc = batch_pair () in
  let rsp_prod0 = get (N.test_rx_sring cl) 8 in
  let before = Cstruct.to_string (N.test_rx_sring cl) in
  N.test_drain (fun () -> write_s fc (frame 60 'x'); N.test_close fc);
  ignore before;
  check "batch: a device closed before the flush is not pushed"
    (get (N.test_rx_sring cl) 8 = rsp_prod0);
  (* a frame written through write_locked (an aggregated one) between two
     deferred ones: the client gets the three in order, each whole *)
  let cl, fc = batch_pair ~gso:true () in
  let tcp_frame n c =
    let b = Bytes.make n c in
    Bytes.set_uint16_be b 12 0x0800;
    Bytes.set_uint8 b 14 0x45; Bytes.set_uint8 b 23 6; Bytes.set_uint8 b (14 + 20 + 12) 0x50;
    Bytes.to_string b in
  let rsp_prod0 = get (N.test_rx_sring cl) 8 in
  N.test_drain (fun () ->
      write_s fc (frame 60 'p');
      write_s fc (tcp_frame 5000 'q');
      write_s fc (frame 60 'r'));
  (* the aggregated one's slots, before the client posts requests in them *)
  let slot i = Cstruct.to_string ~off:(64 + 8 * ((rsp_prod0 + i) land 255)) ~len:8 (N.test_rx_sring cl) in
  let first = slot 1 and descriptor = slot 2 and second = slot 3 in
  drain ();
  check (Printf.sprintf "batch: deferred, written whole and deferred frames arrive in order (%s)"
           (String.concat " " (List.rev_map (fun s -> Printf.sprintf "%c%d" s.[59] (String.length s)) !got)))
    (List.rev_map (fun s -> (s.[59], String.length s)) !got = [ ('p', 60); ('q', 5000); ('r', 60) ]);
  (* its descriptor, byte for byte as xen/io/netif.h has it: after the
     first response, which is flagged for it (extra_info 8, more_data 4)
     and, though nothing was said of the frame's checksum, data_validated
     (1); of type GSO (1), none after it, the segments' size, the protocol
     TCPv4 (1). Linux's netfront takes TCPv6's number (2) for this frame
     too, but then its stack will not segment it (tcp4_gso_segment). *)
  let hex s = String.concat " " (List.map (fun c -> Printf.sprintf "%02x" (Char.code c)) (List.of_seq (String.to_seq s))) in
  let flags s = Char.code s.[4] and status s = Char.code s.[6] lor (Char.code s.[7] lsl 8) in
  check (Printf.sprintf "batch: the aggregated one's responses (%s, %s) and between them its GSO descriptor: 1,460 bytes a segment, TCPv4 (%s)"
           (hex first) (hex second) (hex descriptor))
    (flags first = 13 && status first = 4096 && flags second = 0 && status second = 904
     && String.sub descriptor 0 6 = "\001\000\xb4\x05\001\000");
  (* the other way: three frames from the client in one drain of the
     firewall's backend, one hypercall; the third's copy fails (the first
     two share a page of the client's pool, the third has one of its own),
     so it alone is answered with an error and not delivered *)
  let cl, fc = batch_pair () in
  let rx = ref [] in
  St.current := dom_fw;
  ignore (N.listen fc ~header_size:14 (fun f -> rx := Cstruct.to_string f :: !rx; Lwt.return_unit));
  drain ();
  let tx = N.test_tx_sring cl in
  let req_prod0 = get tx 0 in
  St.current := dom_cl;
  List.iter (fun c -> ignore (N.write cl ~size:60 (fun b -> Cstruct.memset b (Char.code c); 60))) [ 'u'; 'v'; 'w' ];
  St.fail_gref := Int32.to_int (Cstruct.LE.get_uint32 tx (64 + 12 * ((req_prod0 + 2) land 255)));
  let c0 = calls () in
  (* the client's frontend loses that frame, as on a wire, and raises nothing *)
  let hook = !Lwt.async_exception_hook in
  let raised = ref 0 in
  Lwt.async_exception_hook := (fun _ -> incr raised);
  drain ();
  Lwt.async_exception_hook := hook;
  St.fail_gref := -1;
  let tx_status i = Cstruct.LE.get_uint16 tx (64 + 12 * ((req_prod0 + i) land 255) + 2) in
  check (Printf.sprintf "batch: three frames read in one drain, one hypercall (%d)" (calls () - c0))
    (calls () - c0 = 1);
  check (Printf.sprintf "batch: the failed copy's frame alone is answered with an error (%d %d %d)"
           (tx_status 0) (tx_status 1) (tx_status 2))
    (tx_status 0 = 0 && tx_status 1 = 0 && tx_status 2 = 0xffff && !raised = 0);
  check (Printf.sprintf "batch: the other two are delivered (%s)" (String.concat "" (List.rev_map (fun s -> String.sub s 0 1) !rx)))
    (List.rev_map (fun s -> String.sub s 0 1) !rx = [ "u"; "v" ]);
  ignore cl;
  (* a frontend given an error response (NETIF_RSP_ERROR, -1), or one
     whose offset and size run past the page: the frame is dropped, the
     page is not lost, nothing raises out of the callback *)
  let cl, fc = client () in
  let delivered = ref 0 in
  St.current := dom_cl;
  ignore (N.listen cl ~header_size:14 (fun _ -> incr delivered; Lwt.return_unit));
  drain ();
  let pages0 = N.test_rx_pages cl in
  let errors0 = !errors in
  let respond ~offset ~status =
    St.current := dom_fw;
    let id = N.test_next_rx_request fc in
    N.test_rx_response fc ~id ~offset ~flags:0 ~status;
    drain ();
    id in
  let ids = [ respond ~offset:0 ~status:(-1); respond ~offset:4000 ~status:200; respond ~offset:0 ~status:60 ] in
  let held = List.filter (N.test_rx_holds cl) ids in
  check (Printf.sprintf "frontend: an error response and one past its page are dropped, their pages back (%d held, %d of %d), one delivered (%d), %d errors logged"
           (List.length held) (N.test_rx_pages cl) pages0 !delivered (!errors - errors0))
    (held = [] && N.test_rx_pages cl = pages0 && !delivered = 1 && !errors - errors0 <= 1);
  (* a frontend listening in place: the callback gets the receive page
     itself, its grant already ended; the page goes back only once the
     callback's promise resolves *)
  let cl, fc = client () in
  let waiter, wake = Lwt.wait () in
  let seen = ref [] and granted = ref [] and held_gref = ref (-1) in
  St.current := dom_cl;
  ignore (N.listen_csum ~in_place:true cl (fun f ~csum:_ ~gso_size:_ ->
      seen := Cstruct.to_string f :: !seen;
      granted := (Xen_os.Xen.table.(!held_gref) <> None) :: !granted;
      if Cstruct.get_char f 0 = 's' then waiter else Lwt.return_unit));
  drain ();
  let pages0 = N.test_rx_pages cl in
  let rsp = get (N.test_rx_sring cl) 8 in
  held_gref := rx_req_gref cl (rsp land 255);
  write_s fc (frame 60 's');
  drain ();
  let while_held = N.test_rx_pages cl in
  Lwt.wakeup wake ();
  drain ();
  held_gref := rx_req_gref cl ((rsp + 1) land 255);
  write_s fc (frame 70 't');
  drain ();
  check (Printf.sprintf "in place: the frames as written (%s), their grants ended before the callback (%s)"
           (String.concat " " (List.rev_map (fun f -> Printf.sprintf "%c%d" f.[0] (String.length f)) !seen))
           (String.concat " " (List.rev_map string_of_bool !granted)))
    (List.rev !seen = [ frame 60 's'; frame 70 't' ] && List.for_all not !granted);
  check (Printf.sprintf "in place: the page held while the callback waits (%d of %d), back after (%d)"
           while_held pages0 (N.test_rx_pages cl))
    (while_held = pages0 - 1 && N.test_rx_pages cl = pages0);
  (* a drain that waits for end_access (the backend still has a page
     mapped) leaves the drain for that wait: a frame its callback wrote to
     another vif before is pushed, not held until the wait ends *)
  List.iter (fun in_place ->
      let cl2, fc2 = client () in
      let cl3, fc3 = client () in
      St.current := dom_cl;
      ignore (N.listen cl3 ~header_size:14 (fun _ -> Lwt.return_unit));
      ignore (N.listen_csum ~in_place cl2 (fun f ~csum:_ ~gso_size:_ ->
          St.current := dom_fw;
          if Cstruct.get_char f 0 = 'k' then write_s fc3 (frame 60 'm');
          Lwt.return_unit));
      drain ();
      let rsp3 = get (N.test_rx_sring cl3) 8 in
      let gate, open_gate = Lwt.wait () in
      St.end_access_gate := gate;
      St.end_access_after := 1;
      St.current := dom_fw;
      N.test_drain (fun () -> write_s fc2 (frame 60 'k'); write_s fc2 (frame 60 'l'));
      drain ();
      let pushed_while_waiting = get (N.test_rx_sring cl3) 8 = rsp3 + 1 in
      Lwt.wakeup open_gate ();
      drain ();
      St.end_access_after := -1;
      check (Printf.sprintf "drain waiting in end_access (%s): the frame it wrote before is pushed meanwhile"
               (if in_place then "in place" else "copied"))
        (pushed_while_waiting && get (N.test_rx_sring cl3) 8 = rsp3 + 1))
    [ true; false ];
  (* A listen loop that is cancelled while its callback waits ends its drain
     when the callback does, and not before: a drain that nobody ends would
     hold back every frame written from then on. *)
  let cl2, fc2 = client () in
  let cl3, fc3 = client () in
  St.current := dom_cl;
  ignore (N.listen cl3 ~header_size:14 (fun _ -> Lwt.return_unit));
  let waiter, wake = Lwt.wait () in
  let calls = ref 0 in
  let listening = N.listen cl2 ~header_size:14 (fun _ -> incr calls; waiter) in
  drain ();
  write_s fc2 (frame 60 'x');
  drain ();
  let waits = !calls = 1 && Lwt.is_sleeping listening in
  Lwt.cancel listening;
  drain ();
  let cancelled = Lwt.state listening = Lwt.Fail Lwt.Canceled in
  let at_once () =
    let rsp = get (N.test_rx_sring cl3) 8 in
    write_s fc3 (frame 60 'y');
    let pushed = get (N.test_rx_sring cl3) 8 = rsp + 1 in
    drain ();
    pushed in
  let meanwhile = at_once () in
  Lwt.wakeup wake ();
  drain ();
  check "a listen loop cancelled while its callback waits: a frame to another vif goes at once, then and once the callback ends"
    (waits && cancelled && meanwhile && at_once ());
  (* the mtu a peer wrote into its frontend directory *)
  let mtu s = Net_xenstore.mtu_of_string s in
  check "mtu: 576, 1500, 9000 and 65535 are taken"
    (List.for_all (fun m -> mtu (string_of_int m) = Some m) [ 576; 1500; 9000; 65535 ]);
  check "mtu: 575, 68, 48, 0, -1, 65536 and junk are refused"
    (List.for_all (fun s -> mtu s = None) [ "575"; "68"; "48"; "0"; "-1"; "65536"; "1500x"; "" ]);
  exit (if !failures = 0 then 0 else 1)
