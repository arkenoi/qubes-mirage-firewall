(* The firewall's packet path end to end, in one process: a netvm backend,
   the firewall's uplink frontend and client backend, and a client frontend,
   all real mirage-net-xen code over the simulated Xen of xen_os.ml, with the
   firewall's own Dispatcher.uplink_listen and Dispatcher.conf_vif in the
   middle. Every event delivery is one wake-up of the domain owning the port;
   its wall time and allocation are charged to that domain.

   pipeline.exe -test   checks, exit status 1 on a failure:
     - nothing keeps notifying at idle;
     - notifications and wake-ups per frame;
     - every frame the client and the netvm receive equals a reference
       model of the firewall's rewrite (MACs, addresses, ports, TTL, TOS
       and ECN cleared, CWR/ECE cleared, urgent pointer zeroed, checksums
       recomputed), over random lengths and payloads, a UDP flow, IPv4
       fragments and ACKs.
   pipeline.exe [-frames N] [-batch B] [-plen P] [-ackevery K] [-gso] ...
     prints the firewall's cost per frame. *)

open Lwt.Infix
module N = Dispatcher.Netif
module Eth = Dispatcher.Eth
module St = Xen_os.Stats
module A = Xen_os.Activations

let dom_nv = 0 and dom_fw = 1 and dom_cl = 2
let set_dom d = St.current := d
let now () = Mtime_clock.elapsed_ns ()

let arg_test = ref false
let arg_frames = ref 200_000
let arg_batch = ref 8
let arg_plen = ref 1448
let arg_flows = ref 4
let arg_natfill = ref 0
let arg_ack_every = ref 0
let arg_ackonly = ref false
let arg_gso = ref false
let arg_clnogso = ref false
let speclist = [
  "-test", Arg.Set arg_test, " run the checks";
  "-frames", Arg.Set_int arg_frames, "N frames";
  "-batch", Arg.Set_int arg_batch, "B frames per producer wake-up";
  "-plen", Arg.Set_int arg_plen, "P TCP payload bytes";
  "-flows", Arg.Set_int arg_flows, "F active flows";
  "-natfill", Arg.Set_int arg_natfill, "N extra idle NAT flows";
  "-ackevery", Arg.Set_int arg_ack_every, "K the client ACKs every K frames";
  "-ack", Arg.Set arg_ackonly, " ACKs only (client to netvm)";
  "-gso", Arg.Set arg_gso, " the netvm may send frames above the MTU";
  "-clnogso", Arg.Set arg_clnogso, " the client does not take GSO frames";
]

let ip = Ipaddr.V4.of_string_exn
let mac = Macaddr.of_string_exn
let fw_ip = ip "10.137.0.5" and netvm_ip = ip "10.137.0.1" and client_ip = ip "10.137.0.20"
let mac_fu = mac "00:16:3e:5e:6c:05"
let mac_nvb = mac "fe:ff:ff:ff:ff:ff"
let mac_cl = mac "00:16:3e:5e:6c:14"
let mac_fcb = mac "fe:ff:ff:ff:ff:ff"
let server i = Ipaddr.V4.of_int32 (Int32.add (Ipaddr.V4.to_int32 (ip "185.220.101.1")) (Int32.of_int (i mod 200)))
let server_port i = 443 + i / 200
let client_port i = 30000 + i

(* ---- frames ---- *)
let csum = Tcpip_checksum.ones_complement
let csum_list = Tcpip_checksum.ones_complement_list
let pseudo ~src ~dst ~proto len = Ipv4_packet.Marshal.pseudoheader ~src ~dst ~proto len

(* An Ethernet frame with an IPv4/TCP packet, valid checksums, DF, the
   Linux option layout NOP,NOP,TS. *)
let tcp_frame ?(tos = 0) ?(flags = 0x10) ?(urg = 0) ?(ttl = 64) ?(id = 1) ~smac ~dmac ~src ~dst ~sport ~dport ~seq ~ackn payload =
  let plen = Cstruct.length payload in
  let thl = 32 in
  let tot = 20 + thl + plen in
  let f = Cstruct.create (14 + tot) in
  Cstruct.blit_from_string (Macaddr.to_octets dmac) 0 f 0 6;
  Cstruct.blit_from_string (Macaddr.to_octets smac) 0 f 6 6;
  Cstruct.BE.set_uint16 f 12 0x0800;
  let i = Cstruct.shift f 14 in
  Cstruct.set_uint8 i 0 0x45; Cstruct.set_uint8 i 1 tos; Cstruct.BE.set_uint16 i 2 tot;
  Cstruct.BE.set_uint16 i 4 id; Cstruct.BE.set_uint16 i 6 0x4000; Cstruct.set_uint8 i 8 ttl;
  Cstruct.set_uint8 i 9 6;
  Cstruct.BE.set_uint32 i 12 (Ipaddr.V4.to_int32 src); Cstruct.BE.set_uint32 i 16 (Ipaddr.V4.to_int32 dst);
  Cstruct.BE.set_uint16 i 10 (csum (Cstruct.sub i 0 20));
  let t = Cstruct.shift i 20 in
  Cstruct.BE.set_uint16 t 0 sport; Cstruct.BE.set_uint16 t 2 dport;
  Cstruct.BE.set_uint32 t 4 seq; Cstruct.BE.set_uint32 t 8 ackn;
  Cstruct.set_uint8 t 12 ((thl / 4) lsl 4); Cstruct.set_uint8 t 13 flags;
  Cstruct.BE.set_uint16 t 14 501; Cstruct.BE.set_uint16 t 18 urg;
  Cstruct.set_uint8 t 20 1; Cstruct.set_uint8 t 21 1; Cstruct.set_uint8 t 22 8; Cstruct.set_uint8 t 23 10;
  Cstruct.BE.set_uint32 t 24 seq; Cstruct.BE.set_uint32 t 28 77l;
  Cstruct.blit payload 0 t thl plen;
  Cstruct.BE.set_uint16 t 16 (csum_list [ pseudo ~src ~dst ~proto:`TCP (thl + plen); Cstruct.sub t 0 (thl + plen) ]);
  f

let udp_frame ~smac ~dmac ~src ~dst ~sport ~dport payload =
  let plen = Cstruct.length payload in
  let ipv4 = { Ipv4_packet.src; dst; id = 7; off = 0x4000; ttl = 64; proto = 17; options = Cstruct.empty } in
  let pkt = `IPv4 (ipv4, `UDP ({ Udp_packet.src_port = sport; dst_port = dport }, payload)) in
  ignore plen;
  let len = Nat_packet.length pkt in
  let buf = Cstruct.create (14 + len) in
  ignore (Ethernet.Packet.into_cstruct { Ethernet.Packet.source = smac; destination = dmac; ethertype = `IPv4 } buf);
  (match Nat_packet.into_cstruct pkt (Cstruct.shift buf 14) with Ok _ -> () | Error _ -> failwith "udp");
  buf

(* Split an Ethernet/IPv4 frame into two IPv4 fragments (DF cleared). *)
let fragment frame =
  let i = Cstruct.shift frame 14 in
  let tot = Cstruct.BE.get_uint16 i 2 in
  let first = ((tot - 20) / 2) land (lnot 7) in
  let part off len more =
    let f = Cstruct.create (14 + 20 + len) in
    Cstruct.blit frame 0 f 0 34;
    Cstruct.blit i (20 + off) f 34 len;
    let h = Cstruct.shift f 14 in
    Cstruct.BE.set_uint16 h 2 (20 + len);
    Cstruct.BE.set_uint16 h 6 ((if more then 0x2000 else 0) lor (off / 8));
    Cstruct.BE.set_uint16 h 10 0; Cstruct.BE.set_uint16 h 10 (csum (Cstruct.sub h 0 20));
    f in
  [ part 0 first true; part first (tot - 20 - first) false ]

(* ---- the reference model of the firewall's rewrite ---- *)
let expected ~smac ~dmac ~src ~dst ~sport ~dport frame =
  let i = Cstruct.shift frame 14 in
  let tot = Cstruct.BE.get_uint16 i 2 in
  let o = Cstruct.create (14 + tot) in
  Cstruct.blit frame 14 o 14 tot;
  Cstruct.blit_from_string (Macaddr.to_octets dmac) 0 o 0 6;
  Cstruct.blit_from_string (Macaddr.to_octets smac) 0 o 6 6;
  Cstruct.BE.set_uint16 o 12 0x0800;
  let h = Cstruct.shift o 14 in
  Cstruct.set_uint8 h 1 0;
  Cstruct.set_uint8 h 8 (Cstruct.get_uint8 h 8 - 1);
  Cstruct.BE.set_uint32 h 12 (Ipaddr.V4.to_int32 src); Cstruct.BE.set_uint32 h 16 (Ipaddr.V4.to_int32 dst);
  Cstruct.BE.set_uint16 h 10 0; Cstruct.BE.set_uint16 h 10 (csum (Cstruct.sub h 0 20));
  let t = Cstruct.shift h 20 in
  (match Cstruct.get_uint8 h 9 with
   | 6 ->
     Cstruct.BE.set_uint16 t 0 sport; Cstruct.BE.set_uint16 t 2 dport;
     Cstruct.set_uint8 t 12 (Cstruct.get_uint8 t 12 land 0xf0);
     Cstruct.set_uint8 t 13 (Cstruct.get_uint8 t 13 land 0x3f);
     if Cstruct.get_uint8 t 13 land 0x20 = 0 then Cstruct.BE.set_uint16 t 18 0;
     Cstruct.BE.set_uint16 t 16 0;
     Cstruct.BE.set_uint16 t 16 (csum_list [ pseudo ~src ~dst ~proto:`TCP (tot - 20); Cstruct.sub t 0 (tot - 20) ])
   | 17 ->
     Cstruct.BE.set_uint16 t 0 sport; Cstruct.BE.set_uint16 t 2 dport;
     Cstruct.BE.set_uint16 t 6 0;
     let c = csum_list [ pseudo ~src ~dst ~proto:`UDP (tot - 20); Cstruct.sub t 0 (tot - 20) ] in
     Cstruct.BE.set_uint16 t 6 (if c = 0 then 0xffff else c)
   | _ -> ());
  o

(* ---- accounting ---- *)
let t_ns = Array.make 8 0L
let mw = Array.make 8 0.
let deliveries = Array.make 8 0
let reset_acct () =
  Array.fill t_ns 0 8 0L; Array.fill mw 0 8 0.; Array.fill deliveries 0 8 0;
  Array.iter St.reset St.per_dom

(* Netif.Totals counts for the whole process, and here the process is four
   domains: each one's totals are swapped in while it runs. *)
type totals = { f : int array; b : int array; mutable n : int; mutable g : int }
let totals = Array.init 8 (fun _ -> { f = Array.make 5 0; b = Array.make 5 0; n = 0; g = 0 })
let save_side (s : Netif.Totals.side) a =
  a.(0) <- s.rx_frames; a.(1) <- s.rx_bytes; a.(2) <- s.tx_frames; a.(3) <- s.tx_bytes; a.(4) <- s.wakes
let load_side (s : Netif.Totals.side) a =
  s.rx_frames <- a.(0); s.rx_bytes <- a.(1); s.tx_frames <- a.(2); s.tx_bytes <- a.(3); s.wakes <- a.(4)
let running = ref (-1)
let swap_in d =
  if !running <> d then begin
    if !running >= 0 then begin
      let t = totals.(!running) in
      save_side Netif.Totals.frontends t.f; save_side Netif.Totals.backends t.b;
      t.n <- !Netif.Totals.notifications; t.g <- !Netif.Totals.grant_copies
    end;
    let t = totals.(d) in
    load_side Netif.Totals.frontends t.f; load_side Netif.Totals.backends t.b;
    Netif.Totals.notifications := t.n; Netif.Totals.grant_copies := t.g;
    running := d
  end

let set d = set_dom d; swap_in d

let timed d f =
  set d;
  let w0 = Gc.minor_words () in
  let t0 = now () in
  let r = f () in
  t_ns.(d) <- Int64.add t_ns.(d) (Int64.sub (now ()) t0);
  mw.(d) <- mw.(d) +. (Gc.minor_words () -. w0);
  r

let run_until_idle () =
  let n = ref 0 in
  while not (Queue.is_empty A.runq) do
    incr n;
    if !n > 1_000_000 then failwith "runaway: the domains keep notifying each other";
    let p = Queue.pop A.runq in
    let d = Hashtbl.find Xen_os.Eventchn.owner p in
    if timed d (fun () -> A.deliver_one p) then deliveries.(d) <- deliveries.(d) + 1
  done;
  !n

let failures = ref 0
let check name ok =
  Printf.printf "%s %s\n%!" (if ok then "PASS" else "FAIL") name;
  if not ok then incr failures

let rules =
  let root = Dao.db_root client_ip in
  List.fold_left (fun m (k, v) -> Qubes.DB.KeyMap.add (root ^ "/" ^ k) v m) Qubes.DB.KeyMap.empty
    [ "0000", "action=accept specialtarget=dns";
      "0001", "action=accept proto=icmp";
      "0002", "action=drop dst4=169.254.0.0/16";
      "0003", "action=drop proto=tcp dstports=25-25";
      "0004", "action=accept" ]

let () =
  Arg.parse (Arg.align speclist) (fun _ -> ()) "pipeline.exe [options]";
  Logs.set_level (Some Logs.Warning);
  Logs.set_reporter (Logs.format_reporter ());
  let mtu = 1500 in
  let get_ts () = Mtime_clock.elapsed_ns () in
  let poll p = match Lwt.poll p with Some x -> x | None -> failwith "blocked" in
  set dom_fw;
  let fu = poll (N.test_front ~vif_id:0 ~backend_id:dom_nv ~mac:mac_fu ~mtu ~peer_accepts_gso_v4:false) in
  set dom_nv;
  let nv = poll (N.test_back ~domid:dom_fw ~device_id:0 ~frontend_mac:mac_fu ~mac:mac_nvb ~mtu ~front:fu
                   ~peer_accepts_gso_v4:!arg_gso) in
  set dom_cl;
  let cl = poll (N.test_front ~vif_id:0 ~backend_id:dom_fw ~mac:mac_cl ~mtu ~peer_accepts_gso_v4:false) in
  set dom_fw;
  let fc = poll (N.test_back ~domid:dom_cl ~device_id:0 ~frontend_mac:mac_cl ~mac:mac_fcb ~mtu ~front:cl
                   ~peer_accepts_gso_v4:(not !arg_clnogso)) in
  (* the firewall, as unikernel.ml and Dispatcher build it *)
  let config = { Dao.from_cmdline = true; netvm_ip; our_ip = fw_ip; dns = ip "10.139.1.1"; dns2 = ip "10.139.1.2" } in
  let clients = poll (Client_eth.create config) in
  Nat_table.seed_hash 0x2545f491;
  let nat = My_nat.create ~max_entries:5000 in
  let eth_fu = poll (Eth.connect fu) in
  let interface = new Dispatcher.netvm_iface eth_fu fu (Lwt.return mac_nvb) ~my_ip:fw_ip ~other_ip:netvm_ip in
  let uplink = { Dispatcher.net = fu; eth = eth_fu; arp = Obj.magic (); interface;
                 fragments = Fragments.Cache.empty (256 * 1024); ip = Obj.magic (); udp = Obj.magic ();
                 vif = "device/vif/0"; backend = ""; since = 0L } in
  let router = Dispatcher.create ~config ~clients ~nat ~uplink:(Some uplink) in
  let dns_client _ = Lwt.return (Error (`Msg "no dns")) in
  let dns_servers = [ config.dns; config.dns2 ] in
  let dns_responses = Lwt_mvar.create_empty () in
  ignore (Dispatcher.uplink_listen get_ts dns_responses router);
  Lwt_condition.broadcast router.Dispatcher.uplink_connected ();
  let eth_fc = poll (Eth.connect fc) in
  let iface = new Dispatcher.client_iface eth_fc fc ~domid:dom_cl ~gateway_ip:fw_ip ~client_ip mac_cl in
  iface#set_rules rules;
  ignore (Client_eth.add_client clients iface);
  ignore (Dispatcher.conf_vif get_ts { Dao.ClientVif.domid = dom_cl; device_id = 0 } fc clients dns_client
            dns_servers ~client_ip ~iface ~router ~cleanup_tasks:(Cleanup.create ()) () ());
  (* the two peers *)
  let nv_got = Queue.create () and cl_got = Queue.create () in
  let keep = ref true in
  let xl_port : (int32 * int, int) Hashtbl.t = Hashtbl.create 64 in
  let udp_port = ref 0 in
  set dom_nv; ignore (N.listen nv ~header_size:14 (fun frame ->
      if !keep then Queue.push (Cstruct.of_string (Cstruct.to_string frame)) nv_got;
      if Cstruct.length frame > 54 && Cstruct.get_uint8 frame 23 = 6
         && Cstruct.get_uint8 frame 47 land 0x02 <> 0 then
        Hashtbl.replace xl_port (Cstruct.BE.get_uint32 frame 30, Cstruct.BE.get_uint16 frame 36)
          (Cstruct.BE.get_uint16 frame 34);
      if Cstruct.length frame > 42 && Cstruct.get_uint8 frame 23 = 17 then
        udp_port := Cstruct.BE.get_uint16 frame 34;
      Lwt.return_unit));
  let cl_write f =
    let len = Cstruct.length f in
    N.write cl ~size:len (fun b -> Cstruct.blit f 0 b 0 len; len) >|= fun _ -> () in
  let nv_write f =
    let len = Cstruct.length f in
    N.write nv ~size:len (fun b -> Cstruct.blit f 0 b 0 len; len) >|= fun _ -> () in
  let acks = Array.init !arg_flows (fun i -> Array.init 16 (fun k ->
      tcp_frame ~smac:mac_cl ~dmac:mac_fcb ~src:client_ip ~dst:(server i) ~sport:(client_port i)
        ~dport:(server_port i) ~seq:1001l ~ackn:(Int32.of_int (k * 2896)) (Cstruct.create 0))) in
  let ackc = ref 0 and pend = ref 0 in
  set dom_cl; ignore (N.listen cl ~header_size:14 (fun frame ->
      if !keep then Queue.push (Cstruct.of_string (Cstruct.to_string frame)) cl_got;
      if !arg_ack_every > 0 then begin
        incr pend;
        if !pend >= !arg_ack_every then begin
          pend := 0; incr ackc;
          cl_write acks.(!ackc mod !arg_flows).(!ackc land 15)
        end else Lwt.return_unit
      end else Lwt.return_unit));
  ignore (run_until_idle ());
  (* flows: SYNs from the client through the rules *)
  let nflows = !arg_flows + !arg_natfill in
  for i = 0 to nflows - 1 do
    let f = tcp_frame ~flags:0x02 ~smac:mac_cl ~dmac:mac_fcb ~src:client_ip ~dst:(server i)
        ~sport:(client_port i) ~dport:(server_port i) ~seq:1000l ~ackn:0l (Cstruct.create 0) in
    set dom_cl; ignore (cl_write f); ignore (run_until_idle ())
  done;
  let ports = Array.init !arg_flows (fun i ->
      match Hashtbl.find_opt xl_port (Ipaddr.V4.to_int32 (server i), server_port i) with
      | Some p -> p | None -> failwith (Printf.sprintf "flow %d not NATed" i)) in
  Queue.clear nv_got; Queue.clear cl_got;
  let drive ~frames ~batch gen gdom =
    let sent = ref 0 and pending = ref Lwt.return_unit in
    while !sent < frames || Lwt.is_sleeping !pending do
      if Lwt.is_sleeping !pending then begin
        if Queue.is_empty A.runq then failwith "deadlock: the producer waits and nothing can run"
      end else begin
        let n = min batch (frames - !sent) in
        pending := timed gdom (fun () -> gen n); sent := !sent + n
      end;
      ignore (run_until_idle ())
    done in
  let gen_of next = fun n ->
    let rec go n = if n = 0 then Lwt.return_unit else next () >>= fun () -> go (n - 1) in go n in
  if !arg_test then begin
    (* 1. idle: one frame each way, then nothing may keep running *)
    reset_acct ();
    let f = tcp_frame ~smac:mac_nvb ~dmac:mac_fu ~src:(server 0) ~dst:fw_ip ~sport:(server_port 0)
        ~dport:ports.(0) ~seq:1l ~ackn:1001l (Cstruct.create 100) in
    set dom_nv; ignore (nv_write f);
    let n = run_until_idle () in
    check (Printf.sprintf "idle: a frame's wake-ups end (%d deliveries)" n) (n < 20);
    (* 2. counts per data frame, one frame per wake-up, client ACKs every 2 *)
    arg_ack_every := 2;
    let frames = 2000 in
    let c = ref 0 in
    let down = Array.init 16 (fun k -> tcp_frame ~smac:mac_nvb ~dmac:mac_fu ~src:(server 0) ~dst:fw_ip
                                 ~sport:(server_port 0) ~dport:ports.(0) ~seq:(Int32.of_int k) ~ackn:1001l
                                 (Cstruct.create 1448)) in
    reset_acct ();
    drive ~frames ~batch:1 (gen_of (fun () -> incr c; nv_write down.(!c land 15))) dom_nv;
    let per x = float x /. float frames in
    let fw = St.per_dom.(dom_fw) in
    Printf.printf "  per data frame: fw wakes %.2f notifies %.2f grant copies %.2f; netvm wakes %.2f; client wakes %.2f notifies %.2f\n"
      (per deliveries.(dom_fw)) (per fw.St.notify) (per fw.St.gnt_copy) (per deliveries.(dom_nv))
      (per deliveries.(dom_cl)) (per St.per_dom.(dom_cl).St.notify);
    check "counts: firewall notifies at most 3 per data frame" (per fw.St.notify <= 3.0);
    check "counts: firewall wakes at most 2 per data frame" (per deliveries.(dom_fw) <= 2.0);
    check "counts: the netvm is woken at most 1.5 times per data frame" (per deliveries.(dom_nv) <= 1.5);
    arg_ack_every := 0;
    Queue.clear nv_got; Queue.clear cl_got;
    (* 3. reference model, download: random lengths and payloads, odd
       lengths, TOS/ECN, CWR/ECE, an urgent pointer without URG; a UDP
       flow; fragments *)
    Random.init 42;
    set dom_cl; ignore (cl_write (udp_frame ~smac:mac_cl ~dmac:mac_fcb ~src:client_ip ~dst:(server 0)
                                    ~sport:40000 ~dport:4433 (Cstruct.create 40)));
    ignore (run_until_idle ());
    Queue.clear nv_got;
    let sent = Queue.create () in
    let total = try int_of_string (Sys.getenv "PIPELINE_FRAMES") with Not_found -> 200_000 in
    let next () =
      let i = Random.int !arg_flows in
      let r = Random.int 100 in
      let frames =
        if r < 2 then
          [ udp_frame ~smac:mac_nvb ~dmac:mac_fu ~src:(server 0) ~dst:fw_ip ~sport:4433 ~dport:!udp_port
              (Cstruct.of_string (String.init (Random.int 1400) (fun _ -> Char.chr (Random.int 256)))) ]
        else
          let payload = Cstruct.of_string (String.init (Random.int 1449) (fun _ -> Char.chr (Random.int 256))) in
          let tos = if r < 10 then Random.int 256 else 0 in
          let flags = if r < 15 then 0x10 lor 0xc0 lor (Random.int 2 * 0x08) else 0x10 in
          let urg = if r < 20 then Random.int 65536 else 0 in
          let f = tcp_frame ~tos ~flags ~urg ~id:(Random.int 65536) ~smac:mac_nvb ~dmac:mac_fu ~src:(server i)
              ~dst:fw_ip ~sport:(server_port i) ~dport:ports.(i) ~seq:(Int32.of_int (Random.bits ()))
              ~ackn:(Int32.of_int (Random.bits ())) payload in
          if r >= 97 && Cstruct.length payload > 64 then
            (* DF off for fragments *)
            (let h = Cstruct.shift f 14 in
             Cstruct.BE.set_uint16 h 6 0; Cstruct.BE.set_uint16 h 10 0;
             Cstruct.BE.set_uint16 h 10 (csum (Cstruct.sub h 0 20));
             Queue.push f sent; fragment f)
          else (Queue.push f sent; [ f ]) in
      (match frames with
       | [ u ] when Cstruct.get_uint8 u 23 = 17 -> Queue.push u sent
       | _ -> ());
      Lwt_list.iter_s nv_write frames in
    let nv_frames = ref 0 in
    let next () = (* count what the netvm sends, fragments apart *)
      let before = St.per_dom.(dom_nv).St.gnt_copy in
      next () >|= fun () -> nv_frames := !nv_frames + (St.per_dom.(dom_nv).St.gnt_copy - before) in
    swap_in dom_fw;
    let ns0 = Netstat.take ~now:0L in
    drive ~frames:total ~batch:16 (gen_of next) dom_nv;
    swap_in dom_fw;
    let ns1 = Netstat.take ~now:60_000_000_000L in
    print_endline ("  " ^ Netstat.line ~prev:ns0 ~cur:ns1 ~nat:(My_nat.sizes nat));
    check "[net] line: uplink frames received = frames the netvm sent"
      (ns1.Netstat.uplink.rx_frames - ns0.Netstat.uplink.rx_frames = !nv_frames);
    check "[net] line: client frames sent = frames the client received"
      (ns1.Netstat.clients.tx_frames - ns0.Netstat.clients.tx_frames = Queue.length cl_got);
    let bad = ref 0 and n = ref 0 in
    let first_bad = ref "" in
    Queue.iter (fun f ->
        incr n;
        let proto = Cstruct.get_uint8 f 23 in
        let sport = Cstruct.BE.get_uint16 f 34 in
        let dport = if proto = 17 then 40000 else client_port (sport - 443 + (let s = Cstruct.BE.get_uint32 f 26 in Int32.to_int (Int32.sub s (Ipaddr.V4.to_int32 (server 0))))) in
        let e = expected ~smac:mac_fcb ~dmac:mac_cl ~src:(Ipaddr.V4.of_int32 (Cstruct.BE.get_uint32 f 26))
            ~dst:client_ip ~sport ~dport f in
        match Queue.take_opt cl_got with
        | None -> incr bad; if !first_bad = "" then first_bad := "missing frame"
        | Some g ->
          (* a reassembled packet keeps the first fragment's IP id; compare
             it from the TCP header on, and its addresses *)
          let g, e =
            if Cstruct.BE.get_uint16 (Cstruct.shift f 14) 6 land 0x4000 = 0 && proto = 6 then
              (Cstruct.shift g 26, Cstruct.shift e 26) else (g, e) in
          if not (Cstruct.equal g e) then begin
            incr bad;
            if !first_bad = "" then
              first_bad := Printf.sprintf "frame %d: got %s want %s" !n
                  (Ohex.encode (Cstruct.to_string (Cstruct.sub g 0 (min 60 (Cstruct.length g)))))
                  (Ohex.encode (Cstruct.to_string (Cstruct.sub e 0 (min 60 (Cstruct.length e)))))
          end) sent;
    check (Printf.sprintf "reference model, download: %d frames, %d differ %s" !n !bad !first_bad)
      (!bad = 0 && Queue.is_empty cl_got && !n > 0);
    (* 4. reference model, ACKs to the netvm *)
    let sent = Queue.create () in
    Queue.clear nv_got;
    let next () =
      let i = Random.int !arg_flows in
      let f = tcp_frame ~flags:(if Random.int 10 = 0 then 0xd0 else 0x10) ~tos:(Random.int 4)
          ~smac:mac_cl ~dmac:mac_fcb ~src:client_ip ~dst:(server i) ~sport:(client_port i) ~dport:(server_port i)
          ~seq:(Int32.of_int (Random.bits ())) ~ackn:(Int32.of_int (Random.bits ()))
          (Cstruct.create (if Random.int 4 = 0 then Random.int 600 else 0)) in
      Queue.push (i, f) sent; cl_write f in
    drive ~frames:(total / 4) ~batch:8 (gen_of next) dom_cl;
    let bad = ref 0 and n = ref 0 in
    Queue.iter (fun (i, f) ->
        incr n;
        let e = expected ~smac:mac_fu ~dmac:mac_nvb ~src:fw_ip ~dst:(server i) ~sport:ports.(i)
            ~dport:(server_port i) f in
        match Queue.take_opt nv_got with
        | Some g when Cstruct.equal g e -> ()
        | _ -> incr bad) sent;
    check (Printf.sprintf "reference model, ACKs: %d frames, %d differ" !n !bad) (!bad = 0 && !n > 0);
    (* 5a. aggregated frames from the netvm, for a client that takes GSO
       frames: carried whole (the fast path's limit is the link's frame
       size), checked against the reference model *)
    if !arg_gso && not !arg_clnogso then begin
      Queue.clear cl_got;
      let sent = Queue.create () in
      let next () =
        let payload = Cstruct.of_string (String.init (1449 + Random.int 60000) (fun _ -> Char.chr (Random.int 256))) in
        let f = tcp_frame ~tos:(Random.int 4) ~flags:(0x10 lor (Random.int 2 * 0x08) lor (Random.int 4 * 0x40))
            ~smac:mac_nvb ~dmac:mac_fu ~src:(server 0) ~dst:fw_ip ~sport:(server_port 0) ~dport:ports.(0)
            ~seq:(Int32.of_int (Random.bits ())) ~ackn:1001l payload in
        Queue.push f sent; nv_write f in
      drive ~frames:2000 ~batch:4 (gen_of next) dom_nv;
      let bad = ref 0 in
      Queue.iter (fun f ->
          let e = expected ~smac:mac_fcb ~dmac:mac_cl ~src:(server 0) ~dst:client_ip ~sport:(server_port 0)
              ~dport:(client_port 0) f in
          match Queue.take_opt cl_got with
          | Some g when Cstruct.equal g e -> ()
          | _ -> incr bad) sent;
      check (Printf.sprintf "GSO frames for a client with GSO: %d frames carried whole, %d differ" (Queue.length sent) !bad)
        (!bad = 0 && Queue.is_empty cl_got)
    end;
    (* 5. aggregated frames from the netvm, for a client that takes no GSO
       frames: cut into segments, never a header-only frame *)
    if !arg_gso && !arg_clnogso then begin
      Queue.clear cl_got;
      let sent = Queue.create () in
      let next () =
        let payload = Cstruct.of_string (String.init (1449 + Random.int 20000) (fun _ -> Char.chr (Random.int 256))) in
        let f = tcp_frame ~flags:(0x10 lor (Random.int 2 * 0x08)) ~smac:mac_nvb ~dmac:mac_fu ~src:(server 0) ~dst:fw_ip
            ~sport:(server_port 0) ~dport:ports.(0) ~seq:(Int32.of_int (Random.bits ())) ~ackn:1001l payload in
        Queue.push f sent; nv_write f in
      drive ~frames:2000 ~batch:4 (gen_of next) dom_nv;
      let bad = ref 0 and segs = ref 0 and short = ref 0 in
      Queue.iter (fun f ->
          let i = Cstruct.shift f 14 in
          let tot = Cstruct.BE.get_uint16 i 2 in
          let want = Cstruct.to_string (Cstruct.sub i 52 (tot - 52)) in
          let got = Buffer.create tot in
          while Buffer.length got < String.length want && not (Queue.is_empty cl_got) do
            let g = Queue.pop cl_got in
            incr segs;
            if Cstruct.length g <= 14 then incr short
            else begin
              let gi = Cstruct.shift g 14 in
              let gt = Cstruct.BE.get_uint16 gi 2 in
              if Cstruct.length g > 1514 || Cstruct.BE.get_uint32 (Cstruct.shift gi 20) 4
                                           <> Int32.add (Cstruct.BE.get_uint32 (Cstruct.shift i 20) 4)
                                             (Int32.of_int (Buffer.length got)) then incr bad;
              if csum_list [ pseudo ~src:(server 0) ~dst:client_ip ~proto:`TCP (gt - 20); Cstruct.sub gi 20 (gt - 20) ] <> 0
              then incr bad;
              Buffer.add_string got (Cstruct.to_string (Cstruct.sub gi 52 (gt - 52)))
            end
          done;
          if Buffer.contents got <> want then incr bad) sent;
      check (Printf.sprintf "GSO frames for a client without GSO: %d frames cut into %d segments, %d wrong, %d header-only"
               (Queue.length sent) !segs !bad !short) (!bad = 0 && !short = 0 && !segs > Queue.length sent)
    end;
    exit (if !failures = 0 then 0 else 1)
  end;
  (* ---- the benchmark ---- *)
  keep := false;
  let plen = !arg_plen in
  let down = Array.init !arg_flows (fun i -> Array.init 16 (fun k ->
      tcp_frame ~smac:mac_nvb ~dmac:mac_fu ~src:(server i) ~dst:fw_ip ~sport:(server_port i)
        ~dport:ports.(i) ~seq:(Int32.of_int (k * plen)) ~ackn:1001l
        (Cstruct.of_string (String.init plen (fun j -> Char.chr ((j * 7 + k) land 0xff)))))) in
  let cnt = ref 0 in
  let gen, gdom =
    if !arg_ackonly then
      gen_of (fun () -> incr cnt; cl_write acks.(!cnt mod !arg_flows).((!cnt / !arg_flows) land 15)), dom_cl
    else gen_of (fun () -> incr cnt; nv_write down.(!cnt mod !arg_flows).((!cnt / !arg_flows) land 15)), dom_nv in
  drive ~frames:(min 20000 !arg_frames) ~batch:!arg_batch gen gdom;
  reset_acct ();
  let g0 = Gc.quick_stat () in
  drive ~frames:!arg_frames ~batch:!arg_batch gen gdom;
  let g1 = Gc.quick_stat () in
  let frames = !arg_frames in
  let per x = float x /. float frames in
  let fw = St.per_dom.(dom_fw) in
  Printf.printf "%s b%d p%d f%d n%d ack%d%s: fw %.0f ns/frame %.0f words/frame; wakes %.3f notifies %.3f grant-copies %.3f; netvm wakes %.3f client wakes %.3f; promoted %.1f w/frame\n%!"
    (if !arg_ackonly then "ack" else "down") !arg_batch plen !arg_flows !arg_natfill !arg_ack_every
    (if !arg_gso then " gso" else "")
    (Int64.to_float t_ns.(dom_fw) /. float frames) (mw.(dom_fw) /. float frames)
    (per deliveries.(dom_fw)) (per fw.St.notify) (per fw.St.gnt_copy)
    (per deliveries.(dom_nv)) (per deliveries.(dom_cl))
    ((g1.Gc.promoted_words -. g0.Gc.promoted_words) /. float frames)
