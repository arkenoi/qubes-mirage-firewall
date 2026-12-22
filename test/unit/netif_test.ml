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

(* every event pending, delivered *)
let drain () =
  let module A = Xen_os.Activations in
  while not (Queue.is_empty A.runq) do
    let p = Queue.pop A.runq in
    St.current := Hashtbl.find Xen_os.Eventchn.owner p;
    ignore (A.deliver_one p)
  done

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

let write fc =
  St.current := dom_fw;
  match Lwt.state (N.write fc ~size:60 (fun b -> Cstruct.memset b 0x55; 60)) with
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
     waits for them (a writer that does holds tx_mutex, and syncwrite is
     not tried then), and arming makes the client notify us of every
     refill. *)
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
  (* the mtu a peer wrote into its frontend directory *)
  let mtu s = Net_xenstore.mtu_of_string s in
  check "mtu: 576, 1500, 9000 and 65535 are taken"
    (List.for_all (fun m -> mtu (string_of_int m) = Some m) [ 576; 1500; 9000; 65535 ]);
  check "mtu: 575, 68, 48, 0, -1, 65536 and junk are refused"
    (List.for_all (fun s -> mtu s = None) [ "575"; "68"; "48"; "0"; "-1"; "65536"; "1500x"; "" ]);
  exit (if !failures = 0 then 0 else 1)
