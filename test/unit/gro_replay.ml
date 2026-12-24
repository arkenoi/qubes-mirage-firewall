(* Aggregated frames from a mirage netvm, as that netvm writes them, through
   the firewall's real packet path to its clients.

   data/corenet-gro.cap holds the receive slots qubes-mirage-net's netback
   wrote for its software GRO's output (its scripts/test-gro.sh, run with
   GRO_CAPTURE=FILE, writes it: its Gro and patched netback, addressed to
   this test's uplink): every response slot in ring order, the GSO
   descriptor slots included, each 8 bytes as written, and the bytes each
   data slot's response names in its page. Here they are written into the
   firewall's uplink netfront's receive ring as they are (only a data
   slot's id becomes the id of the request it answers, which the frontend
   chose), frame by frame, as many as its posted requests take before it
   runs, into the request pages. The firewall's own netfront, fast and slow
   paths, NAT and netback then write them to a client this test plays as
   Linux's xen-netfront reads a receive ring: requests posted with the
   ring index as id, responses taken by position, the GSO descriptor and
   slot limits as xennet_get_responses, xennet_get_extras and
   xennet_set_skb_gso check them.

   gro_replay.exe [-clnogso] [-client-gso] [-out FILE] CAPTURE
     the client takes GSO frames (feature-gso-tcpv4), or not with
     -clnogso. Each frame the client gets is checked against the netvm's,
     independently of the firewall's code: with GSO, the same frame as
     the firewall's rewrite gives it (MACs, the client's address and port,
     TTL less one, both checksums recomputed over the whole frame here),
     its first slot flagged data_validated (as the netvm flagged it, and
     as every frame with a descriptor is) and not csum_blank, a
     descriptor exactly when it is longer than the link, carrying the
     netvm's segment size (536 for a smaller one, and no more than the
     link's own); without GSO, the frames of one segment unchanged in the
     same way and each longer one cut into segments of the same size as
     Linux's tcp_gso_segment cuts it (here too), with both checksums
     right. A frame of several segments that fits the link is cut for
     either client. And for both: every connection's payload bytes, in
     order, are the netvm's; Linux's netfront would take every frame; the
     uplink's receive pages all come back, each posted again. At the end
     the aggregated frames come once more, with the error status Linux's
     netback gives a page it could not fill: they go nowhere and cost no
     receive request. With -out the client's receive slots are written to
     FILE in the same format (for qubes-mirage-tor's
     netfront test). With -client-gso the firewall runs with --client-gso,
     which changes nothing for what comes from the netvm.
   gro_replay.exe -bench [-clnogso] [-mb N] CAPTURE CASE
     the firewall's cost per MB of payload of case CASE, replayed over and
     over, as pipeline.exe counts it. *)

open Lwt.Infix
open Wire
open Linux_netfront
open Domains
module N = Dispatcher.Netif
module Eth = Dispatcher.Eth

let dom_nv = 0 and dom_fw = 1 and dom_cl = 2

let arg_clnogso = ref false
let arg_client_gso = ref false
let arg_out = ref ""
let arg_bench = ref false
let arg_mb = ref 64
let arg_level = ref 256
let anon = ref []

let speclist =
  [ ("-clnogso", Arg.Set arg_clnogso, " the client does not take GSO frames");
    ("-client-gso", Arg.Set arg_client_gso, " the firewall takes GSO frames from its clients");
    ("-out", Arg.Set_string arg_out, "FILE write the client's receive slots to FILE");
    ("-bench", Arg.Set arg_bench, " the cost per MB of one case (CAPTURE CASE)");
    ("-mb", Arg.Set_int arg_mb, "N (-bench) MB of payload to replay");
    ("-level", Arg.Set_int arg_level, "N the client keeps at most N receive requests posted (256)") ]

let ip = Ipaddr.V4.of_string_exn
let mac = Macaddr.of_string_exn

(* as qubes-mirage-net's capture addresses them *)
let fw_ip = ip "10.137.0.5" and netvm_ip = ip "10.137.0.1" and client_ip = ip "10.137.0.20"
let server = ip "192.0.2.10" and server_port = 443
let nat_port k = 40001 + k
let client_port k = 30000 + k
let flows = 3
let mac_fu = mac "00:16:3e:5e:6c:05"
let mac_nvb = mac "fe:ff:ff:ff:ff:ff"
let mac_cl = mac "00:16:3e:5e:6c:14"
let mac_fcb = mac "fe:ff:ff:ff:ff:ff"
let mtu = 1500

let frames_of c = List.concat c.batches

(* What the firewall is to make of a TCP frame from the netvm, for the
   client: as its slow path would marshal it (the fast path's promise) *)
let rewrite d =
  let dport = be16 d (14 + ip_header d + 2) in
  translated ~macs:(mac_cl, mac_fcb) ~dst:client_ip ~dport:(client_port (dport - nat_port 0)) d

(* The fast path leaves a segment with two SACK blocks or more to the slow
   path, which parses and marshals it with mirage-tcpip's options: the
   blocks come back in reverse order (fast_path.ml), the frame is flagged
   with nothing (a checksum it computed itself) unless it goes with a GSO
   descriptor. Pinned, so that a change shows. *)
let slow_path d = sack_blocks d <> None

let failures = ref 0
let passes = ref 0
let check name ok =
  Printf.printf "%s %s\n%!" (if ok then "PASS" else "FAIL") name;
  if ok then incr passes else incr failures

(* A SYN from the client, built here *)
let syn k =
  tcp_frame ~macs:(mac_fcb, mac_cl) ~src:client_ip ~dst:server ~sport:(client_port k) ~dport:server_port ~seq:1000 ~ack:0
    ~flags:0x02 ~id:1 ~window:64240 ""

(* A seed after which My_nat's next port is [port] (1024 + Random.int
   64511, its pick_free_port) *)
let seed_for port =
  let rec go s = if s > 50_000_000 then failwith "no seed" else (Random.init s; if 1024 + Random.int (0xffff - 1024) = port then s else go (s + 1)) in
  go 0

let () =
  Arg.parse (Arg.align speclist) (fun a -> anon := !anon @ [ a ]) "gro_replay.exe [options] CAPTURE [CASE]";
  Logs.set_level (Some Logs.Warning);
  Logs.set_reporter (Logs.format_reporter ());
  let capture = match !anon with c :: _ -> c | [] -> failwith "no capture named" in
  let cases = read_capture capture in
  (* Two things Linux's GRO does and qubes-mirage-net's does not: it merges
     segments however short they are, and segments without DF. Frames of the
     capture made so. *)
  let made name suffix say =
    let c = List.find (fun c -> c.name = name) cases in
    let say f = if gso_of f > 0 then say f else f in
    { name = name ^ suffix; batches = List.map (List.map say) c.batches }
  in
  let short =
    made "536-byte segments, no PSH" ", said to be 200" (fun f ->
        match f.slots with
        | first :: (x, _) :: rest ->
            let b = Bytes.of_string x in
            Bytes.set_uint16_le b 2 200;
            { slots = first :: (Bytes.to_string b, "") :: rest }
        | _ -> assert false)
  and no_df =
    made "path MSS 1380 + timestamps" ", without DF" (fun f ->
        match f.slots with
        | (raw, d) :: rest ->
            let b = Bytes.of_string d in
            set16 b 20 0;
            set16 b 24 0;
            set16 b 24 (lnot (sum16 (Bytes.to_string b) 14 20) land 0xffff);
            { slots = (raw, Bytes.to_string b) :: rest }
        | _ -> assert false)
  in
  let made = [ short; no_df ] in
  let get_ts () = Mtime_clock.elapsed_ns () in
  let poll p = match Lwt.poll p with Some x -> x | None -> failwith "blocked" in
  let gso = not !arg_clnogso in
  set_dom dom_fw;
  let fu = poll (N.test_front ~vif_id:0 ~backend_id:dom_nv ~mac:mac_fu ~mtu ~peer_accepts_gso_v4:false ()) in
  set_dom dom_nv;
  let nv = poll (N.test_back ~domid:dom_fw ~device_id:0 ~frontend_mac:mac_fu ~mac:mac_nvb ~mtu ~front:fu
                   ~peer_accepts_gso_v4:false ()) in
  let peer = create ~dom:dom_cl ~level:!arg_level in
  set_dom dom_fw;
  let fc = poll (N.test_back_rings ~domid:dom_cl ~device_id:0 ~frontend_mac:mac_cl ~mac:mac_fcb ~mtu
                   ~tx_ring_ref:(Int32.of_int peer.tx_gref) ~rx_ring_ref:(Int32.of_int peer.rx_gref)
                   ~event_channel:(string_of_int peer.port) ~peer_accepts_gso_v4:gso ()) in
  let config = { Dao.from_cmdline = true; netvm_ip; our_ip = fw_ip; dns = ip "10.139.1.1"; dns2 = ip "10.139.1.2" } in
  let clients = poll (Client_eth.create config) in
  Nat_table.seed_hash 0x2545f491;
  let nat = My_nat.create ~max_entries:5000 in
  let eth_fu = poll (Eth.connect fu) in
  let interface = new Dispatcher.netvm_iface eth_fu fu (Lwt.return mac_nvb) ~my_ip:fw_ip ~other_ip:netvm_ip in
  let uplink = { Dispatcher.net = fu; eth = eth_fu; arp = Obj.magic (); interface;
                 fragments = Dispatcher.fragment_cache "the uplink"; ip = Obj.magic (); udp = Obj.magic ();
                 vif = "device/vif/0"; backend = ""; since = 0L; let_go = ignore } in
  let router = Dispatcher.create ~client_gso:!arg_client_gso ~config ~clients ~nat ~uplink:(Some uplink) in
  let dns_client _ = Lwt.return (Error (`Msg "no dns")) in
  let dns_responses = Lwt_mvar.create_empty () in
  ignore (Dispatcher.uplink_listen get_ts dns_responses router);
  Lwt_condition.broadcast router.Dispatcher.uplink_connected ();
  let eth_fc = poll (Eth.connect fc) in
  let iface = new Dispatcher.client_iface eth_fc fc ~domid:dom_cl ~gateway_ip:fw_ip ~client_ip mac_cl in
  let root = Dao.db_root client_ip in
  iface#set_rules (Qubes.DB.KeyMap.add (root ^ "/0000") "action=accept" Qubes.DB.KeyMap.empty);
  ignore (Client_eth.add_client clients iface);
  ignore (Dispatcher.conf_vif get_ts { Dao.ClientVif.domid = dom_cl; device_id = 0 } fc clients dns_client
            [ config.dns; config.dns2 ] ~client_ip ~iface ~router ~cleanup_tasks:(Cleanup.create ()) () ());
  (* the netvm sees the SYNs; the ports the NAT chose *)
  let seen_ports = Hashtbl.create 4 in
  set_dom dom_nv;
  ignore (N.listen_csum nv (fun frame ~csum:_ ~gso_size:_ ->
      if Cstruct.length frame >= 54 && Cstruct.get_uint8 frame 23 = 6 && Cstruct.get_uint8 frame 47 land 0x02 <> 0 then
        Hashtbl.replace seen_ports (Cstruct.BE.get_uint16 frame 34) (Cstruct.BE.get_uint16 frame 36);
      Lwt.return_unit));
  refill peer;
  run_until_idle ();
  for k = 0 to flows - 1 do
    Random.init (seed_for (nat_port k));
    send peer (syn k);
    run_until_idle ();
    take peer;
    refill peer;
    run_until_idle ()
  done;
  let ports_ok = List.for_all (fun k -> Hashtbl.find_opt seen_ports (nat_port k) = Some server_port) (List.init flows Fun.id) in
  check (Printf.sprintf "setup: the NAT gave the client's %d connections the capture's ports (%d SYNs seen)" flows
           (Hashtbl.length seen_ports)) ports_ok;
  if not ports_ok then exit 1;
  peer.got <- [];
  let pages0 = N.test_rx_pages fu in
  (* the uplink's receive requests the netvm has yet to answer (req_prod
     less rsp_prod): a slot given up without posting its page again lowers
     them for good, and not the page count *)
  let posted () =
    let s = N.test_rx_sring fu in
    Int32.to_int (Int32.sub (Cstruct.LE.get_uint32 s 0) (Cstruct.LE.get_uint32 s 8)) in
  let posted0 = posted () in
  (* Replay [frames]: written while the uplink's posted requests take them,
     then everything runs, the client takes its frames and posts again *)
  let replay frames =
    (* one turn: everything runs, the client takes what it got and posts
       again; true if it got anything *)
    let turn () =
      run_until_idle ();
      let before = peer.rx_cons in
      take peer; refill peer; run_until_idle ();
      peer.rx_cons <> before
    in
    let rec go = function
      | [] ->
          (* until a turn brings nothing, twice *)
          let rec drain idle = if idle < 2 then drain (if turn () then 0 else idle + 1) in
          drain 0
      | f :: rest ->
          let rec put k =
            set_dom dom_nv;
            if N.test_rx_write_raw nv f.slots then ()
            else if k = 0 then failwith "the uplink posts no requests"
            else (ignore (turn ()); put (k - 1))
          in
          put 10_000;
          go rest
    in
    go frames
  in
  (* each batch's frames, then what came of them *)
  let replay_case c =
    List.map (fun b -> let n0 = List.length peer.got in replay b;
               let rec firsts k l = if k = 0 then [] else match l with x :: r -> x :: firsts (k - 1) r | [] -> [] in
               List.rev (firsts (List.length peer.got - n0) peer.got)) c.batches
  in
  let link_mss d =
    let ihl = (Char.code d.[14] land 0xf) * 4 in
    let thl = (Char.code d.[14 + ihl + 12] lsr 4) * 4 in
    mtu - ihl - thl
  in
  if !arg_bench then begin
    let name = match !anon with [ _; n ] -> n | _ -> failwith "-bench CAPTURE CASE" in
    let c = match List.find_opt (fun c -> c.name = name) cases with Some c -> c | None -> failwith ("no case " ^ name) in
    let payload f = let d = bytes_of f in let ihl = (Char.code d.[14] land 0xf) * 4 in
      be16 d 16 - ihl - ((Char.code d.[14 + ihl + 12] lsr 4) * 4) in
    let per_pass = List.fold_left (fun a f -> a + payload f) 0 (frames_of c) in
    let passes = max 1 (!arg_mb * 1048576 / per_pass) in
    for _ = 1 to max 1 (passes / 10) do ignore (replay_case c); peer.got <- [] done;
    reset_acct ();
    let g0 = Gc.quick_stat () in
    let got = ref 0 in
    for _ = 1 to passes do
      ignore (replay_case c);
      got := !got + List.length peer.got;
      peer.got <- []
    done;
    let g1 = Gc.quick_stat () in
    let mb = float (passes * per_pass) /. 1048576. in
    let fw = St.per_dom.(dom_fw) in
    let pm x = float x /. mb in
    Printf.printf
      "%s, client %s: per MB of payload: netvm frames %.0f, client frames %.0f, fw copy ops %.0f, copy hypercalls %.0f, notifies %.0f, wakes %.0f, words %.0f (promoted %.0f), ns %.0f (noisy)\n%!"
      name (if gso then "with GSO" else "without GSO")
      (pm (passes * List.length (frames_of c))) (pm !got) (pm fw.St.gnt_copy) (pm fw.St.gnt_copy_calls) (pm fw.St.notify)
      (pm deliveries.(dom_fw)) (mw.(dom_fw) /. mb)
      ((g1.Gc.promoted_words -. g0.Gc.promoted_words) /. mb)
      (Int64.to_float t_ns.(dom_fw) /. mb);
    exit 0
  end;
  let out = ref [] in
  List.iter (fun c ->
      peer.got <- [];
      let e0 = List.length peer.linux_errors in
      let out_batches = replay_case c in
      let got = List.concat out_batches in
      if not (List.memq c made) then out := { name = c.name; batches = out_batches } :: !out;
      let c = { c with batches = [ frames_of c ] } in
      let frames_in = frames_of c in
      let ins = List.map bytes_of frames_in in
      let outs = List.map bytes_of got in
      let problems = ref [] in
      let bad fmt = Printf.ksprintf (fun m -> problems := m :: !problems) fmt in
      (* what the netvm sent: right, to begin with *)
      List.iteri (fun i d -> if not (ipv4_ok d && tcp_ok d) then bad "netvm frame %d: a wrong checksum" i) ins;
      let gso_in = List.length (List.filter (fun f -> gso_of f > 0) frames_in) in
      (* the frames the client is to get, each with its checksum flag and
         its descriptor's segment size: data_validated as the netvm said,
         where the fast path takes the frame, and with every descriptor;
         nothing where the slow path marshals it (cuts it, or leaves it its
         options) *)
      let want =
        List.concat_map
          (fun f ->
            let d = bytes_of f in
            let slow = slow_path d in
            let e = if slow then reverse_sack (rewrite d) else rewrite d in
            let mss = match gso_of f with 0 -> link_mss d | g -> min (link_mss d) (max 536 g) in
            let headers = 14 + mtu - link_mss d and long = String.length d > 14 + mtu in
            if long && gso then [ (e, 1, mss) ]
            else if long || (gso_of f > 0 && String.length d > headers + mss) then
              List.map (fun x -> (x, 0, 0)) (cut ~mss e)
            else [ (e, (if slow then 0 else 1), 0) ])
          frames_in
      in
      if List.length outs <> List.length want then bad "%d frames where %d" (List.length outs) (List.length want)
      else
        List.iteri (fun i ((w, fl, g), (o, fo)) ->
            if first_flags fo land 3 <> fl then bad "frame %d: checksum flags %#x, not %#x" i (first_flags fo land 3) fl;
            if o <> w then bad "frame %d: not the netvm's, rewritten or as Linux would cut it (%s)" i (first_diff o w);
            if not (ipv4_ok o && tcp_ok o) then bad "frame %d: a wrong checksum" i;
            if gso_of fo <> g then bad "frame %d: gso_size %d where %d" i (gso_of fo) g;
            if g = 0 && String.length o > 14 + mtu then bad "frame %d: %d bytes" i (String.length o))
          (List.combine want (List.combine outs got));
      let s_in = List.map (fun (p, b, r) -> (client_port (p - nat_port 0), b, r)) (streams ins) in
      if streams outs <> s_in then bad "the connections' bytes or sequence numbers differ";
      let lin = List.length peer.linux_errors - e0 in
      if lin > 0 then bad "%d slots xen-netfront would refuse (%s)" lin (List.hd peer.linux_errors);
      if peer.id_mismatches > 0 then bad "%d response ids not their request's" peer.id_mismatches;
      List.iter (bad "%s") peer.tx_errors;
      let pages = N.test_rx_pages fu in
      if pages <> pages0 then bad "the uplink holds %d receive pages, not %d" pages pages0;
      if posted () <> posted0 then bad "the uplink has %d receive requests posted, not %d" (posted ()) posted0;
      let gso_out = List.length (List.filter (fun f -> gso_of f > 0) got) in
      let sizes = List.sort_uniq compare (List.filter_map (fun f -> match gso_of f with 0 -> None | g -> Some g) got) in
      check
        (Printf.sprintf "%s, client %s: %d netvm frames (%d GSO) -> %d frames (%d GSO, gso_size %s, %d slots)%s" c.name
           (if gso then "with GSO" else "without GSO") (List.length ins) gso_in (List.length got) gso_out
           (String.concat "," (List.map string_of_int sizes))
           (List.fold_left (fun a f -> a + List.length f.slots) 0 got)
           (match List.rev !problems with
            | [] -> ""
            | l -> "; problems: " ^ String.concat "; " (List.filteri (fun i _ -> i < 8) l)))
        (!problems = []))
    (cases @ made);
  if !arg_out <> "" then write_capture !arg_out (List.rev !out);
  peer.got <- [];
  let failed f =
    let raw = Bytes.of_string (fst (List.hd f.slots)) in
    Bytes.set_int16_le raw 6 (-1);
    { slots = (Bytes.to_string raw, "") :: List.tl f.slots }
  in
  let l = List.filter (fun f -> gso_of f > 0) (List.concat_map frames_of cases) in
  Logs.set_level (Some Logs.Error); (* a line or two for each otherwise *)
  replay (List.map failed l);
  check
    (Printf.sprintf "%d aggregated frames whose first slot has an error status: the client gets %d; %d receive requests posted (%d before), %d pages (%d)"
       (List.length l) (List.length peer.got) (posted ()) posted0 (N.test_rx_pages fu) pages0)
    (l <> [] && peer.got = [] && posted () = posted0 && N.test_rx_pages fu = pages0);
  Printf.printf "SUMMARY %d passed, %d failed\n" !passes !failures;
  exit (if !failures = 0 then 0 else 1)
