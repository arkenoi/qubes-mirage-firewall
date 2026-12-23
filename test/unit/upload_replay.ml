(* Upload with --client-gso: what client qubes send, aggregated frames
   included, through the firewall's real netback, fast and slow paths, rules,
   NAT and netfront, to its netvm and to another client.

   Client A is played twice. As Linux's xen-netfront (linux_netfront.ml):
   the headers and some of the payload in one area, the rest in fragments
   that start and end anywhere, the checksum blank, a descriptor after the
   first request. And as qubes-mirage-tor's: data/core-tor-tx.cap holds the
   transmit slots its real netfront wrote for its real TCP/IP stack's
   upload, and then for frames up to the longest it takes, every slot as it
   stood in the ring, 12 bytes each, with the bytes it named; here they are
   written into the client's ring as they are, but for each request's grant.

   The netvm reads the uplink's transmit ring slot by slot as Linux's
   xen-netback does (linux_netback.ml), and answers it. Every frame it gets
   is compared, byte for byte and in order, with what the client's frame is
   to become, which wire.ml works out without the firewall's code: other
   MACs, the firewall's address and port, the TTL less one; still in one
   piece, its TCP checksum blank and a descriptor with the client's segment
   size, if the netvm takes GSO frames; or cut as Linux's tcp_gso_segment
   would cut it, both checksums right (or TCP's blank, for a netvm that
   takes that). Client B gets what A sends it in the same way. Every slot of
   the client's is to be answered, and no page to be left with the netvm.

   The firewall connects to all of them as it does on Xen: its dispatcher's
   own connect and add_client, over the keys the other sides and dom0 write
   in xenstore.

   upload_replay.exe [-nogso] [-noblank] [-clnogso] [-out FILE] CAPTURE
     the netvm takes GSO frames (feature-gso-tcpv4), or not with -nogso; it
     takes blank checksums in ordinary frames, or not with -noblank (Linux's
     does, qubes-mirage-net's and qubes-mirage-firewall's do not); client B
     takes GSO frames, or not with -clnogso. With -out the transmit slots
     the netvm read are written to FILE, in the capture's format, for
     qubes-mirage-net's tests of what it makes of them: a Linux client's
     upload, qubes-mirage-tor's, a few frames with other segment sizes and
     TCP options, and what is cut for a netvm that takes no GSO frames.
   upload_replay.exe -bench [-nogso] [-noblank] [-off] [-payload N] [-push N] [-mb N]
     the firewall's cost per MB of upload in frames with N bytes of payload,
     N of them a push, as pipeline.exe counts it; with -off --client-gso is
     off. *)

open Wire
open Linux_netfront
open Domains
module N = Dispatcher.Netif
module Eth = Dispatcher.Eth
module Nv = Linux_netback

let dom_nv = 0 and dom_fw = 1 and dom_a = 2 and dom_b = 3 and dom_nv2 = 4

let arg_nogso = ref false
let arg_noblank = ref false
let arg_clnogso = ref false
let arg_out = ref ""
let arg_bench = ref false
let arg_off = ref false
let arg_payload = ref (45 * 1448)
let arg_push = ref 1
let arg_mb = ref 64
let anon = ref []

let speclist =
  [ ("-nogso", Arg.Set arg_nogso, " the netvm does not take GSO frames");
    ("-noblank", Arg.Set arg_noblank, " the netvm does not take blank checksums in ordinary frames");
    ("-clnogso", Arg.Set arg_clnogso, " client B does not take GSO frames");
    ("-out", Arg.Set_string arg_out, "FILE write the uplink's transmit slots to FILE");
    ("-bench", Arg.Set arg_bench, " the cost per MB of upload");
    ("-off", Arg.Set arg_off, " (-bench) --client-gso off");
    ("-payload", Arg.Set_int arg_payload, "N (-bench) bytes of payload a frame (65160)");
    ("-push", Arg.Set_int arg_push, "N (-bench) frames a push (1)");
    ("-mb", Arg.Set_int arg_mb, "N (-bench) MB of payload to send (64)") ]

let ip = Ipaddr.V4.of_string_exn
let mac = Macaddr.of_string_exn

(* as the captures of the neighbours address them *)
let fw_ip = ip "10.137.0.5" and netvm_ip = ip "10.137.0.1"
let a_ip = ip "10.137.0.20" and b_ip = ip "10.137.0.21"
let server = ip "192.0.2.10"
let mac_fu = mac "00:16:3e:5e:6c:05"
let mac_nvb = mac "fe:ff:ff:ff:ff:ff"
let mac_a = mac "00:16:3e:5e:6c:14"
let mac_b = mac "00:16:3e:5e:6c:15"
let mac_fcb = mac "fe:ff:ff:ff:ff:ff"
let mtu = 1500

(* Netif.min_gso_size: a peer is not left more segments to make than this
   allows it *)
let min_whole = 536

(* ---- the results ---- *)

let failures = ref 0
let passes = ref 0
let check name ok =
  Printf.printf "%s %s\n%!" (if ok then "PASS" else "FAIL") name;
  if ok then incr passes else incr failures

let problems = ref []
let bad fmt = Printf.ksprintf (fun m -> problems := m :: !problems) fmt

(* the problems since the last such line *)
let verdict fmt =
  Printf.ksprintf (fun name ->
      let l = List.rev !problems in
      problems := [];
      check (match l with
          | [] -> name
          | l -> name ^ "; problems: " ^ String.concat "; " (List.filteri (fun i _ -> i < 6) l)
                 ^ (if List.length l > 6 then Printf.sprintf " (%d in all)" (List.length l) else "")) (l = [])) fmt

(* ---- the firewall with its neighbours ---- *)

type client = { p : Linux_netfront.t; ip : Ipaddr.V4.t; mac : Macaddr.t }

type world = {
  config : Dao.network_config;
  router : Dispatcher.t;
  a : client;
  b : client;
  mutable nv : Nv.t;
  mutable read : Nv.skb list; (* what the netvm got, newest first *)
  mutable answering : bool;
  mutable unanswered : string array; (* slots it has read and not answered *)
}

let grants () = let s = St.per_dom.(dom_fw) in s.St.grant_access - s.St.end_access

(* what an uplink has granted to its netvm before it sends anything: 256
   pages to receive in and the two rings *)
let idle_uplink = 258

let xs_write_key k v = Linux_netfront.now (Xen_os.Xs.write () k v)
let xs_write dir l = List.iter (fun (k, v) -> xs_write_key (dir ^ "/" ^ k) v) l
let xs_read path = Linux_netfront.now (Xen_os.Xs.read () path)

let client_back dom = Printf.sprintf "backend/vif/%d/0" dom

(* Domain [dom] is our netvm from now on: dom0's keys and its backend's,
   and what replace_uplink and the unikernel's main do about it *)
let netvm_arrives ~dom config (router : Dispatcher.t) =
  let back = Printf.sprintf "/local/domain/%d/backend/vif/%d/0" dom dom_fw in
  xs_write back
    ([ ("feature-rx-copy", "1"); ("feature-sg", "1"); ("state", "4") ]
     @ (if !arg_nogso then [] else [ ("feature-gso-tcpv4", "1") ])
     @ if !arg_noblank then [] else [ ("feature-ipv6-csum-offload", "1") ]);
  xs_write "device/vif/0" [ ("backend", back); ("backend-id", string_of_int dom); ("mac", Macaddr.to_string mac_fu) ];
  xs_write_key "domid" (string_of_int dom_fw);
  set_dom dom_fw;
  let connecting = Dispatcher.connect ~client_gso:router.client_gso config in
  run_until_idle ();
  Linux_netfront.now (Dispatcher.update router ~config ~uplink:(Some (Linux_netfront.now connecting)));
  let key k = xs_read ("device/vif/0/" ^ k) in
  let nv = Nv.attach ~dom ~front_dom:dom_fw
      ((Int32.of_string (key "tx-ring-ref"), Int32.of_string (key "rx-ring-ref")), key "event-channel") in
  set_dom dom_fw;
  router.uplink_lost <- false;
  Lwt_condition.broadcast router.uplink_connected ();
  nv

(* A client qube starts: dom0's keys and its frontend's, the firewall's own
   add_client, and its rules *)
let client_arrives router ~dom ~ip ~mac ~gso rules =
  let p = Linux_netfront.create ~dom ~level:256 in
  let own = Printf.sprintf "/local/domain/%d/device/vif/0" dom and back = client_back dom in
  xs_write back [ ("frontend", own); ("frontend-id", string_of_int dom) ];
  xs_write own
    [ ("backend", back); ("backend-id", string_of_int dom_fw); ("mac", Macaddr.to_string mac); ("request-rx-copy", "1");
      ("feature-rx-notify", "1"); ("feature-sg", "1"); ("feature-gso-tcpv4", if gso then "1" else "0");
      ("tx-ring-ref", string_of_int p.tx_gref); ("rx-ring-ref", string_of_int p.rx_gref);
      ("event-channel", string_of_int p.port); ("state", "3") ];
  set_dom dom_fw;
  Lwt.async (fun () ->
      Dispatcher.add_client Mtime_clock.elapsed_ns (fun _ -> Lwt.return (Error (`Msg "no dns"))) [] ~router
        { Dao.ClientVif.domid = dom; device_id = 0 } ip () ~cleanup_tasks:(Cleanup.create ()));
  run_until_idle ();
  let module M = Qubes.DB.KeyMap in
  let iface = Option.get (Client_eth.lookup router.Dispatcher.clients ip) in
  iface#set_rules (List.fold_left (fun m (i, r) -> M.add (Printf.sprintf "%s/%04d" (Dao.db_root ip) i) r m) M.empty
                     (List.mapi (fun i r -> (i, r)) rules));
  refill p;
  { p; ip; mac }

(* The netvm's answer to a request for its address *)
let arp_reply d =
  if be16 d 20 <> 1 || String.sub d 38 4 <> Ipaddr.V4.to_octets netvm_ip then None
  else
    let b = Bytes.of_string (String.sub d 0 42) in
    let mac_nvb = Macaddr.to_octets mac_nvb in
    Bytes.blit_string d 22 b 0 6; Bytes.blit_string mac_nvb 0 b 6 6;
    set16 b 20 2;
    Bytes.blit_string mac_nvb 0 b 22 6; Bytes.blit_string d 38 b 28 4; Bytes.blit_string d 22 b 32 10;
    Some (Bytes.to_string b)

let answer w =
  let slots = w.unanswered in
  w.unanswered <- [||];
  if slots <> [||] then Nv.answer w.nv (Nv.answers slots)

(* Everything runs until nothing is left to do; the netvm and the clients
   take what they got, and post again. *)
let rec turn w =
  run_until_idle ();
  let slots = Nv.take w.nv in
  List.iter (function
      | Nv.Skb s when be16 s.data 12 = 0x0806 -> Option.iter (Nv.send w.nv) (arp_reply s.data)
      | Nv.Skb s -> w.read <- s :: w.read
      | Dropped -> bad "a frame Linux's netback drops"
      | Fatal why -> bad "a frame for which Linux's netback disables the device: %s" why)
    (Nv.reads slots);
  w.unanswered <- Array.append w.unanswered slots;
  if w.answering then answer w;
  let taken () = w.a.p.rx_cons + w.b.p.rx_cons in
  let before = taken () in
  List.iter (fun c -> take c.p; refill c.p) [ w.a; w.b ];
  run_until_idle ();
  if slots <> [||] || taken () <> before then turn w

(* a neighbour asks for the firewall's address *)
let arp_request () =
  let b = Bytes.make 42 '\000' in
  Bytes.fill b 0 6 '\xff'; Bytes.blit_string (Macaddr.to_octets mac_nvb) 0 b 6 6;
  set16 b 12 0x0806; set16 b 14 1; set16 b 16 0x0800; set16 b 18 0x0604; set16 b 20 1;
  Bytes.blit_string (Macaddr.to_octets mac_nvb) 0 b 22 6; Bytes.blit_string (Ipaddr.V4.to_octets netvm_ip) 0 b 28 4;
  Bytes.blit_string (Ipaddr.V4.to_octets fw_ip) 0 b 38 4;
  Bytes.to_string b

let make_world ~client_gso () =
  Hashtbl.reset Xen_os.Xs.store;
  let config = { Dao.from_cmdline = true; netvm_ip; our_ip = fw_ip; dns = ip "10.139.1.1"; dns2 = ip "10.139.1.2" } in
  set_dom dom_fw;
  let clients = Linux_netfront.now (Client_eth.create config) in
  Nat_table.seed_hash 0x2545f491;
  let nat = My_nat.create ~max_entries:5000 in
  let router = Dispatcher.create ~client_gso ~config ~clients ~nat ~uplink:None in
  Lwt.async (fun () -> Dispatcher.uplink_listen Mtime_clock.elapsed_ns (Lwt_mvar.create_empty ()) router);
  let nv = netvm_arrives ~dom:dom_nv config router in
  let a = client_arrives router ~dom:dom_a ~ip:a_ip ~mac:mac_a ~gso:true [ "action=drop proto=tcp dstports=25-25"; "action=accept" ] in
  let b = client_arrives router ~dom:dom_b ~ip:b_ip ~mac:mac_b ~gso:(not !arg_clnogso) [ "action=accept" ] in
  let w = { config; router; nv; a; b; read = []; answering = true; unanswered = [||] } in
  turn w;
  w

(* The uplink is taken down as replace_uplink has it done *)
let netvm_leaves w =
  let r = w.router in
  set_dom dom_fw;
  let stopped = Lwt_condition.wait r.uplink_disconnected in
  r.uplink_lost <- true;
  Lwt_condition.broadcast r.uplink_disconnect ();
  turn w;
  if Lwt.is_sleeping stopped then bad "the uplink did not stop";
  r.uplink <- None

(* ---- what a client sends ---- *)

(* A frame as the client means it, both checksums right; the segment size of
   its descriptor, or 0; whether its checksum is left blank; its slots *)
type sent = { d : string; gso : int; blank : bool; f : Wire.frame }

let rng = Random.State.make [| 0x75706c |]
let int n = Random.State.int rng n

let count areas = List.fold_left (fun a (o, n) -> a + ((o + n + 4095) / 4096)) 0 areas

(* Where a frame's bytes may lie in a Linux guest: the headers and none,
   some or much of the payload in the linear area, which ends up anywhere
   in its page, at most at the page's end (its first piece holds 14 bytes or
   more: xennet_start_xmit); the rest in fragments of up to 32 KB. A frame
   of more than 18 pieces is made linear first (skb_linearize). *)
let areas d =
  let len = String.length d and h = headers d in
  let linear = match int 3 with 0 -> h | 1 -> min len (h + int 1000) | _ -> min len (h + int 8000) in
  let start = match int 3 with 0 -> int (4096 - h) | 1 -> 4096 - 14 - int h | _ -> 66 in
  let rec fragments left =
    if left = 0 then []
    else
      let n = min left (match int 5 with 0 -> 1 + int 32768 | 1 -> 1 + int 4096 | 2 -> 4096 | _ -> 32768) in
      ((if int 2 = 0 then 0 else int 4096), n) :: fragments (left - n) in
  let l = (start, linear) :: fragments (len - linear) in
  if count l <= 18 && List.length l <= 18 then l else [ (int 2048, len) ]

let linux ?(gso = 0) d = { d; gso; blank = true; f = lay_out ~gso_size:gso (areas d) (blank d) }

(* A connection of a client's, and what it has sent *)
type flow = {
  from : client;
  dst : Ipaddr.V4.t;
  sport : int;
  dport : int;
  options : string; (* on every segment *)
  isn : int;
  mutable off : int; (* bytes of payload sent *)
  mutable id : int; (* the next segment's IP id *)
  mutable nat : int; (* its port at the firewall, 0 until known *)
}

(* the byte at [off] of any connection's stream *)
let stream off = Char.unsafe_chr (((off * 7) + (off / 251)) land 0xff)

let timestamps = "\001\001\008\010\x01\x02\x03\x04\x05\x06\x07\x08"
let sack n = Printf.sprintf "\001\001\005%c" (Char.chr (2 + (8 * n))) ^ String.init (8 * n) (fun i -> Char.chr (0x40 + i))

let flow ?(options = timestamps) ?(isn = 1000) ?(id = 1) from dst ~sport ~dport =
  { from; dst; sport; dport; options; isn; off = 0; id; nat = 0 }

(* The next [n] bytes of the connection in one frame, of [segs] segments *)
let data ?(flags = 0x10) ?tos ?ttl ?df ?urgent ?ip_options ?(segs = 1) fl n =
  let d = tcp_frame ?tos ?ttl ?df ?urgent ?ip_options ~macs:(mac_fcb, fl.from.mac) ~src:fl.from.ip ~dst:fl.dst ~sport:fl.sport ~dport:fl.dport
      ~seq:((fl.isn + 1 + fl.off) land 0xffff_ffff) ~ack:7777 ~flags ~id:fl.id ~options:fl.options
      (String.init n (fun i -> stream (fl.off + i))) in
  fl.off <- fl.off + n;
  fl.id <- (fl.id + segs) land 0xffff;
  d

(* a GSO frame, as Linux makes one; an ordinary one if it is a single
   segment *)
let aggregate ?flags ?tos ?ttl ?df ?urgent ?ip_options ~gso fl n =
  let segs = (n + gso - 1) / gso in
  let d = data ?flags ?tos ?ttl ?df ?urgent ?ip_options ~segs fl n in
  if n > gso then linux ~gso d else linux d

let send w from frames =
  List.iter (fun s ->
      if not (transmit from.p s.f) then begin
        push from.p; turn w;
        if not (transmit from.p s.f) then failwith "send: the client's ring stays full"
      end) frames;
  push from.p;
  turn w

(* the connection's SYN; its port at the firewall is on what the netvm got *)
let connect w fl =
  let syn = tcp_frame ~macs:(mac_fcb, fl.from.mac) ~src:fl.from.ip ~dst:fl.dst ~sport:fl.sport ~dport:fl.dport ~seq:fl.isn ~ack:0
      ~flags:0x02 ~window:64240 ~options:"\002\004\005\180\004\002\001\003\003\007\001\001" "" in
  send w fl.from [ linux syn ];
  (match w.read with
   | s :: _ when be32 s.data 38 = fl.isn && be16 s.data 36 = fl.dport -> fl.nat <- be16 s.data 34
   | _ -> ());
  w.read <- [];
  fl

let to_server ?options ?isn ?id ?(from = fun w -> w.a) w ~sport =
  let fl = connect w (flow ?options ?isn ?id (from w) server ~sport ~dport:443) in
  if fl.nat = 0 then bad "the netvm got no SYN";
  fl

(* ---- what is to become of it ---- *)

type kind = Fast | Slow (* parsed and marshalled: a flow's first packet, one with two SACK blocks or IP options *)

(* The segment size a frame goes on with: the client's, or what the link
   leaves *)
let mss s = min s.gso (mtu - (headers s.d - 14))

(* whether it is an aggregate of two segments or more, and goes whole to a
   peer that takes such *)
let aggregated s = s.gso > 0 && payload s.d > mss s
let whole s = aggregated s && String.length s.d > mtu + 14 && mss s >= min_whole

(* to the netvm: each frame's bytes, its first request's checksum flags and
   its descriptor's segment size *)
let to_netvm ?(kind = Fast) ~nat s =
  let d = translated ~macs:(mac_nvb, mac_fu) ~src:fw_ip ~sport:nat s.d in
  let d = if kind = Slow then reverse_sack d else d in
  let ordinary ~blank:b d =
    if kind = Slow then (d, 0, 0)
    else if not b then (d, data_validated, 0)
    else if !arg_noblank then (d, 0, 0)
    else (blank d, csum_blank lor data_validated, 0) in
  if not (aggregated s) then [ ordinary ~blank:s.blank d ]
  else if kind = Fast && whole s && not !arg_nogso then [ (blank d, csum_blank lor data_validated, mss s) ]
  else List.map (ordinary ~blank:true) (cut ~mss:(mss s) d)

(* to client B, which has no NAT entry: always the slow path's *)
let to_b s =
  let d = translated ~macs:(mac_b, mac_fcb) ~routed:false s.d in
  if not (aggregated s) then [ (d, 0, 0) ]
  else if whole s && not !arg_clnogso then [ (d, 0, mss s) ]
  else List.map (fun d -> (d, 0, 0)) (cut ~mss:(mss s) d)

let netvm_got w = let l = List.rev_map (fun (s : Nv.skb) -> (s.data, s.flags, s.gso_size)) w.read in w.read <- []; l
let b_got w = let l = List.rev_map (fun f -> (bytes_of f, first_flags f land 3, gso_of f)) w.b.p.got in w.b.p.got <- []; l

let compare_frames want got =
  if List.length want <> List.length got then bad "%d frames where %d" (List.length got) (List.length want);
  let rec go i = function
    | (w, wf, wg) :: want, (d, f, g) :: got ->
      if d <> w then bad "frame %d: not the client's as it is to be (%s)" i (first_diff d w);
      if f <> wf then bad "frame %d: checksum flags %d, not %d" i f wf;
      if g <> wg then bad "frame %d: gso_size %d, not %d" i g wg;
      if g = 0 && String.length d > mtu + 14 then bad "frame %d: %d bytes without a descriptor" i (String.length d);
      go (i + 1) (want, got)
    | _ -> () in
  go 0 (want, got)

(* What a receiver gets of the connection, whoever cuts the frames: each byte
   once, in its place, no segment longer than the link's *)
let compare_stream ?port fl got =
  let port = Option.value port ~default:fl.nat in
  let next = ref 0 in
  List.iter (fun (d, _, g) ->
      if be16 d (14 + ip_header d) = port then
        List.iter (fun d ->
            if String.length d > mtu + 14 then bad "a segment of %d bytes" (String.length d);
            let off = (be32 d (14 + ip_header d + 4) - fl.isn - 1) land 0xffff_ffff and n = payload d and h = headers d in
            if off <> !next then bad "byte %d of the stream where %d was next" off !next;
            for i = 0 to n - 1 do if d.[h + i] <> stream (off + i) then bad "byte %d of the stream is wrong" (off + i) done;
            next := off + n)
          (if g > 0 then cut ~mss:g d else [ d ])) got;
  if !next <> fl.off then bad "%d bytes of the stream arrived, not %d" !next fl.off

(* the client's slots: every one answered, okay or a descriptor's null, and
   nothing of the firewall's left with the netvm *)
let settled ?(refused = 0) w c =
  let p = c.p in
  if Hashtbl.length p.tx_ref <> 0 then bad "%d requests of the client's not answered" (Hashtbl.length p.tx_ref);
  if p.descriptors <> 0 then bad "%d descriptor slots of the client's not answered" p.descriptors;
  if List.length p.tx_errors <> refused then
    bad "%d requests refused where %d%s" (List.length p.tx_errors) refused (match p.tx_errors with m :: _ -> " (" ^ m ^ ")" | [] -> "");
  p.tx_errors <- [];
  List.iter (bad "%s") p.linux_errors;
  p.linux_errors <- [];
  if w.nv.taken <> w.nv.answered then bad "%d slots of the uplink's not answered" (w.nv.taken - w.nv.answered)

let slots l = List.fold_left (fun a s -> a + List.length s.f.slots) 0 l
let descriptors got = List.length (List.filter (fun (_, _, g) -> g > 0) got)

let sizes got =
  match List.sort_uniq compare (List.filter_map (fun (_, _, g) -> if g > 0 then Some g else None) got) with
  | [] -> "none"
  | l when List.length l > 6 -> Printf.sprintf "%d sizes from %d to %d" (List.length l) (List.hd l) (List.nth l (List.length l - 1))
  | l -> String.concat "," (List.map string_of_int l)

(* What the netvm read, for -out *)
let recorded : (string * Nv.skb list) list ref = ref []
let record name l = if l <> [] then recorded := (name, l) :: !recorded

(* The frames of one connection, in pushes, to the netvm; [out] picks those
   of them that -out writes *)
let through w name fl ?kind ?(out = fun _ -> []) pushes =
  List.iter (send w fl.from) pushes;
  record name (out (List.rev w.read));
  let l = List.concat pushes in
  let got = netvm_got w in
  compare_frames (List.concat_map (to_netvm ?kind ~nat:fl.nat) l) got;
  compare_stream fl got;
  settled w fl.from;
  verdict "%s: %d frames (%d GSO, %d slots) -> %d frames (%d GSO, gso_size %s), %d bytes" name (List.length l)
    (List.length (List.filter (fun s -> s.gso > 0) l)) (slots l) (List.length got) (descriptors got) (sizes got) fl.off

(* lists of 1 to [most] *)
let rec in_pushes most l =
  if l = [] then []
  else
    let n = 1 + int most in
    List.filteri (fun i _ -> i < n) l :: in_pushes most (List.filteri (fun i _ -> i >= n) l)

(* ---- the cases ---- *)

(* As tcp_write_xmit fills a window: whole segments, 45 at most (a frame is
   below 64 KB), then what is left with PSH, and a FIN. The sequence number
   and the id wrap within a frame. *)
let bulk w =
  let whole fl = List.map (fun k -> aggregate ~gso:1448 fl (k * 1448)) in
  let fl = to_server w ~sport:33000 ~isn:0xffff_0000 ~id:0xffd0 in
  let l = whole fl [ 1; 10; 2; 20; 45; 3 ] in
  let tail = aggregate ~gso:1448 ~flags:0x18 fl ((9 * 1448) + 333) in
  let fin = aggregate ~gso:1448 ~flags:0x19 fl 777 in
  through w "a Linux client's upload" fl ~out:Fun.id (in_pushes 4 (l @ [ tail; fin ]));
  let fl = to_server w ~sport:33001 ~id:0xff00 in
  through w "a Linux client's upload in its longest frames" fl (in_pushes 4 (whole fl [ 45; 45; 45; 17; 45; 40; 45; 45; 45 ]))

(* Any length, segment size, options, TTL and TOS; PSH, CWR and ECE or not,
   an urgent pointer that means nothing, DF or not; a wrapping id *)
let every_size w =
  let flows = List.mapi (fun i options -> to_server w ~options ~sport:(34000 + i) ~isn:(int 0x3fff_ffff * 4) ~id:(int 0x10000))
      [ ""; timestamps; timestamps ^ sack 1; String.make 40 '\001' ] in
  List.iter (fun fl ->
      let headers = 54 + String.length fl.options in
      let l = List.init 150 (fun _ ->
          let gso = match int 6 with 0 -> 1500 + 14 - headers | 1 -> 535 + int 3 | 2 -> 48 + int 100 | _ -> 48 + int (1500 + 14 - headers - 47) in
          let n = match int 4 with 0 -> 1 + int (3 * gso) | 1 -> 65535 - headers | _ -> 1 + int (65535 - headers) in
          let maybe p bit = if int p = 0 then bit else 0 in
          aggregate ~gso ~flags:(0x10 lor maybe 3 8 lor maybe 5 0x40 lor maybe 5 0x80) ~ttl:(2 + int 253) ~tos:(maybe 2 (int 256))
            ~df:(int 4 > 0) ~urgent:(maybe 5 (int 0x10000)) fl n) in
      let few l = List.filteri (fun i _ -> i < 2) (List.filter (fun (s : Nv.skb) -> s.gso_size > 0) l) in
      through w (Printf.sprintf "any length and segment size, %d bytes of TCP options" (String.length fl.options)) fl ~out:few (in_pushes 6 l)) flows

(* What the fast path leaves to the slow one: cut for the netvm even if it
   takes GSO frames *)
let slow_path w =
  let fl = to_server w ~options:(timestamps ^ sack 2) ~sport:35000 in
  let l = List.map (fun (gso, n) -> aggregate ~gso fl n) [ (1428, 30 * 1428); (1428, 3000); (536, 65000) ] in
  through w "two SACK blocks: the slow path cuts" fl ~kind:Slow [ [ List.hd l ]; List.tl l ];
  let fl = to_server w ~sport:35001 in
  through w "IPv4 options: the slow path cuts" fl ~kind:Slow
    [ [ aggregate ~gso:1444 ~ip_options:"\001\001\001\000" fl (20 * 1444) ] ];
  (* no SYN: a flow the NAT table knows no longer, or never did *)
  List.iter (fun (sport, gso, df) ->
      let fl = flow w.a server ~sport ~dport:443 in
      let first = aggregate ~gso ~df fl 17000 in
      send w w.a [ first ];
      (match List.rev w.read with s :: _ -> fl.nat <- be16 s.data 34 | [] -> bad "nothing sent");
      let next = aggregate ~gso ~df fl 17000 in
      send w w.a [ next ];
      let got = netvm_got w in
      compare_frames (to_netvm ~kind:Slow ~nat:fl.nat first @ to_netvm ~nat:fl.nat next) got;
      compare_stream fl got;
      settled w w.a;
      verdict "a flow the NAT table does not know, gso_size %d, %s: its first frame cut, the next %s: %d frames" gso
        (if df then "DF" else "no DF") (if !arg_nogso then "too" else "whole") (List.length got))
    [ (35002, 1448, true); (35003, 1000, true); (35004, 1448, false) ]

(* What is not to be forwarded *)
let dropped w =
  let nothing name frames =
    send w w.a frames;
    let got = netvm_got w and at_b = b_got w in
    if got <> [] || at_b <> [] then bad "%d frames sent on" (List.length got + List.length at_b);
    settled w w.a;
    verdict "%s: %d slots answered, nothing sent on" name (slots frames) in
  let fl = connect w (flow w.a server ~sport:36000 ~dport:25) in
  if fl.nat <> 0 then bad "the SYN was sent on";
  nothing "a port the rules drop" [ aggregate ~gso:1448 fl 65160; aggregate ~gso:1448 fl 9000 ];
  let known = to_server w ~sport:36001 in
  let spoofed = { known with from = { w.a with ip = ip "10.137.0.77" } } in
  nothing "another qube's source address" [ aggregate ~gso:1448 spoofed 20000 ];
  let wrong f = let s = aggregate ~gso:1448 { known with off = 0 } 20000 in f s in
  let with_byte o v s = let b = Bytes.of_string s.d in Bytes.set_uint8 b o v; Bytes.to_string b in
  let relaid s d = { s with d; f = lay_out ~gso_size:s.gso (areas s.d) d } in
  nothing "a wrong IPv4 header checksum" [ wrong (fun s -> relaid s (with_byte 24 (Char.code s.d.[24] lxor 1) s)) ];
  nothing "a full TCP checksum that is wrong"
    [ wrong (fun s -> { s with f = lay_out ~flags:data_validated ~gso_size:s.gso (areas s.d) (with_byte 5000 0 s) }) ];
  (* Of these the firewall would forward the packet, were it not for the
     descriptor: a first fragment, the rest behind it in ordinary frames; a
     UDP datagram with what TCP has in its header where its payload is *)
  let packet s ~proto ?(more = false) ?(offset = 0) body =
    let b = Bytes.of_string (String.sub s.d 0 34 ^ body) in
    set16 b 16 (20 + String.length body);
    set16 b 20 ((if more then 0x2000 else 0) lor (offset / 8));
    Bytes.set_uint8 b 23 proto;
    set16 b 24 0;
    set16 b 24 (lnot (sum16 (Bytes.to_string b) 14 20) land 0xffff);
    Bytes.to_string b in
  let frame ~gso d =
    let blank = gso > 0 in
    { d; gso; blank; f = lay_out ~flags:(if blank then csum_blank lor data_validated else 0) ~gso_size:gso [ (0, String.length d) ] d } in
  let body s = String.sub s.d 34 (String.length s.d - 34) in
  let fragments s =
    let b = body s in
    let n = String.length b in
    let rec go offset =
      if offset >= n then []
      else
        let k = min (if offset = 0 then 14800 else 1480) (n - offset) in
        frame ~gso:(if offset = 0 then s.gso else 0) (packet s ~proto:6 ~more:(offset + k < n) ~offset (String.sub b offset k)) :: go (offset + k) in
    go 0 in
  nothing "a fragment with a descriptor, and the rest" (fragments (wrong Fun.id));
  let datagram s =
    let b = Bytes.of_string (body s) in
    set16 b 4 (Bytes.length b); set16 b 6 0;
    frame ~gso:s.gso (packet s ~proto:17 (Bytes.to_string b)) in
  nothing "UDP with a descriptor" [ datagram (wrong Fun.id) ];
  nothing "RST with a descriptor" [ wrong (fun s -> relaid s (with_sums (with_byte 47 0x14 s))) ];
  (* the connection is none the worse *)
  known.off <- 0;
  through w "the same connection after them" known [ [ aggregate ~gso:1448 known 65160 ] ]

(* Between clients of the firewall *)
let client_to_client w =
  let fl = flow w.a b_ip ~sport:37000 ~dport:8080 in
  ignore (connect w fl);
  (match b_got w with [ (d, _, _) ] when be32 d 38 = fl.isn -> () | l -> bad "%d frames for the SYN" (List.length l));
  let l = List.map (fun (gso, n) -> aggregate ~gso fl n)
      [ (1448, 65160); (1448, 1448); (1448, 1449); (1448, 2 * 1448); (536, 600); (1000, 40000); (535, 20000); (100, 3000); (1448, 4030); (1448, 4031) ] in
  let fin = aggregate ~gso:1448 ~flags:0x19 fl 30000 in
  let l = l @ [ fin ] in
  List.iter (send w w.a) (in_pushes 3 l);
  let got = b_got w in
  compare_frames (List.concat_map to_b l) got;
  compare_stream ~port:fl.sport fl got;
  if netvm_got w <> [] then bad "something for the netvm";
  settled w w.a; settled w w.b;
  verdict "a client to a client %s: %d frames -> %d frames (%d GSO, gso_size %s), %d bytes" (if !arg_clnogso then "without GSO" else "with GSO")
    (List.length l) (List.length got) (descriptors got) (sizes got) fl.off

(* At each limit and one over *)
let limits w =
  let fl = to_server w ~sport:38000 in
  let next name ?(refused = false) ?(dropped = false) s =
    let good = aggregate ~gso:1448 { fl with off = 0 } 3000 in
    send w w.a [ s; good ];
    let got = netvm_got w in
    compare_frames ((if refused || dropped then [] else to_netvm ~nat:fl.nat s) @ to_netvm ~nat:fl.nat good) got;
    let requests = List.length (List.filter (fun (raw, d) -> d <> "" || u16 raw 6 land extra_info <> 0) s.f.slots) in
    settled ~refused:(if refused then requests else 0) w w.a;
    verdict "%s: %s, and the frame behind it goes on" name
      (if refused then "refused" else if dropped then "dropped"
       else match List.filteri (fun i _ -> i < List.length got - List.length (to_netvm ~nat:fl.nat good)) got with
         | [ (_, _, 0) ] -> "one ordinary frame" | [ (_, _, g) ] -> Printf.sprintf "whole, gso_size %d" g
         | l -> Printf.sprintf "%d segments" (List.length l)) in
  let frame ?(options = timestamps) n = data { fl with off = 0; options } n in
  (* [pieces]: how many bytes each request names, at which offset *)
  let laid ?(gso = 1448) ?areas:l d = { d; gso; blank = true; f = lay_out ~gso_size:gso (match l with Some l -> l | None -> areas d) (blank d) } in
  let split n d = (* the headers and n - 1 pieces more *)
    let h = headers d in
    let left = String.length d - h in
    let k = n - 1 in
    (0, h) :: List.init k (fun i -> (0, (left / k) + if i < left mod k then 1 else 0)) in
  let d = frame 65160 in
  next "18 requests, as many as Linux's netfront sends" (laid ~areas:(split 18 d) d);
  next "19 requests" (laid ~areas:(split 19 d) d);
  next "20 requests" ~refused:true (laid ~areas:(split 20 d) d);
  let longest = frame (65535 - 66) in
  next "a frame of 65,535 bytes" (laid longest);
  (* a byte more in the pieces than the 16 bits of the first request's size
     say: 65,536 are 0 there *)
  let over = laid ~areas:(split 18 longest) longest in
  let grow f = match List.rev f.slots with
    | (raw, d) :: rest -> { slots = List.rev ((request ~flags:(u16 raw 6) ~offset:0 ~size:(String.length d + 1), d ^ "x") :: rest) }
    | [] -> f in
  let zero f = match f.slots with (raw, d) :: rest -> { slots = (request ~flags:(u16 raw 6) ~offset:(u16 raw 4) ~size:0, d) :: rest } | [] -> f in
  next "a frame of 65,536 bytes" ~refused:true { over with f = zero (grow over.f) };
  List.iter (fun (gso, n, what) -> next (Printf.sprintf "gso_size %d, %d bytes of payload: %s" gso n what) (laid ~gso (frame n)))
    [ (48, 65469, "the smallest"); (535, 65000, "too small for a peer to cut"); (536, 65000, "the smallest it is left");
      (1448, 65160, "the link's own"); (1449, 65160, "more than the link's");
      (1448, 1448, "one segment"); (1448, 1449, "two"); (65535, 1448, "one segment");
      (8948, 8000, "one the link does not carry") ];
  next "gso_size 47" ~dropped:true (laid ~gso:47 (frame 3000));
  let d = frame 20000 in
  let first n = [ (4096 - n, n); (0, String.length d - n) ] in
  next "14 bytes in the first request" (laid ~areas:(first 14) d);
  next "13 bytes in the first request" ~refused:true (laid ~areas:(first 13) d);
  let past f n = (* the last request runs [n] bytes past its page *)
    match List.rev f.slots with
    | (raw, d) :: rest -> { slots = List.rev ((request ~flags:(u16 raw 6) ~offset:(4096 + n - String.length d) ~size:(String.length d), if n = 0 then d else "") :: rest) }
    | [] -> f in
  let s = laid ~areas:(split 6 d) d in
  next "a request to its page's last byte" { s with f = past s.f 0 };
  let f = past s.f 1 in
  let requests = List.length s.f.slots - 1 in
  send w w.a [ { s with f } ];
  if netvm_got w <> [] then bad "it was sent on";
  settled ~refused:requests w w.a;
  verdict "a request one byte past its page: refused";
  let d = frame ~options:(String.make 40 '\001') 65000 in
  next "a TCP header of 60 bytes" (laid ~gso:1420 d);
  next "a TCP header of 60 bytes, a segment size for 52" (laid ~gso:1448 d)

(* A netvm that does not answer: the uplink's ring fills, the client's
   frames stay in its own ring, and nothing is lost when the netvm goes on *)
let blocked w ~base =
  let fl = to_server w ~sport:39000 in
  let fl_b = to_server w ~sport:39001 ~from:(fun w -> w.b) in
  w.answering <- false;
  let send_until_full c fl =
    let rec go l =
      let s = aggregate ~gso:1448 fl 65160 in
      if List.length l < 64 && transmit c.p s.f then begin push c.p; turn w; go (s :: l) end
      else begin fl.off <- fl.off - 65160; fl.id <- (fl.id - 45) land 0xffff; List.rev l end in
    go [] in
  let l = send_until_full w.a fl in
  let l_b = send_until_full w.b fl_b in
  let out = w.nv.taken - w.nv.answered and granted = grants () - base - idle_uplink in
  if List.length l = 64 then bad "the client's ring never filled";
  if out > 256 || granted > 256 then bad "%d slots, %d pages with the netvm" out granted;
  w.answering <- true;
  answer w;
  turn w;
  let got = netvm_got w in
  let of_port p = List.filter (fun (d, _, _) -> be16 d 34 = p) got in
  compare_frames (List.concat_map (to_netvm ~nat:fl.nat) l) (of_port fl.nat);
  compare_frames (List.concat_map (to_netvm ~nat:fl_b.nat) l_b) (of_port fl_b.nat);
  compare_stream fl got; compare_stream fl_b got;
  settled w w.a; settled w w.b;
  verdict "a netvm that stops: %d slots with it (%d pages granted for sending), %d and %d frames of two clients, all sent on when it answers"
    out granted (List.length l) (List.length l_b)

(* The netvm goes away with frames waiting for it: the clients' slots are
   answered, nobody waits for a netvm that is no longer there, and its pages
   come back. Then another netvm, which takes GSO frames if the first did
   not, and does not if it did. *)
let replaced w ~base =
  let fl = to_server w ~sport:41000 and fl_b = to_server w ~sport:41001 ~from:(fun w -> w.b) in
  let next = to_server w ~sport:41002 in
  w.answering <- false;
  let fill c fl =
    let n = ref 0 in
    while !n < 64 && transmit c.p (aggregate ~gso:1448 fl 65160).f do push c.p; turn w; incr n done;
    !n in
  let l = fill w.a fl in
  let l_b = fill w.b fl_b in
  (* a request for the firewall's address: its answer waits for room too,
     and the uplink's listen loop for that *)
  Nv.send w.nv (arp_request ());
  turn w;
  let before = grants () in
  netvm_leaves w;
  List.iter (fun (c, fl) -> send w c [ aggregate ~gso:1448 fl 65160; linux (data fl 100) ]) [ (w.a, fl); (w.b, fl_b) ];
  w.nv.answered <- w.nv.taken; (* there is no netvm to answer *)
  w.unanswered <- [||];
  settled w w.a; settled w w.b;
  (* what it received in and the two rings stay granted (a TODO of
     mirage-net-xen's), but for the page the request came in *)
  let released = before - grants () and left = grants () - base - (idle_uplink - 1) in
  if left <> 0 then bad "%d pages still granted for sending" left;
  verdict "the netvm goes away: %d and %d frames of two clients answered, and more after them; %d pages for sending released" l l_b released;
  arg_nogso := not !arg_nogso;
  w.answering <- true;
  w.read <- [];
  w.nv <- netvm_arrives ~dom:dom_nv2 w.config w.router;
  turn w;
  through w (Printf.sprintf "the next netvm, which %s" (if !arg_nogso then "takes no GSO frames" else "takes GSO frames")) next
    ~out:(fun l -> if !arg_nogso then l else [])
    (List.map (fun n -> [ aggregate ~gso:1448 next n ]) [ 65160; 1448; 30000 ])

(* Two clients at once, a push of each in turn *)
let together w =
  let fl = to_server w ~sport:40000 and fl_b = to_server w ~sport:40001 ~from:(fun w -> w.b) in
  let sent fl = List.init 60 (fun _ -> aggregate ~gso:1448 fl (1 + int 65160)) in
  let l = sent fl and l_b = sent fl_b in
  let rec go a b = match a, b with
    | [], [] -> ()
    | _ ->
      List.iter (fun (c, x) -> List.iter (fun s -> if not (transmit c.p s.f) then failwith "the ring is full") x; push c.p)
        [ (w.a, (match a with x :: _ -> x | [] -> [])); (w.b, match b with x :: _ -> x | [] -> []) ];
      turn w;
      go (match a with _ :: r -> r | [] -> []) (match b with _ :: r -> r | [] -> []) in
  go (in_pushes 5 l) (in_pushes 5 l_b);
  let got = netvm_got w in
  let of_port p = List.filter (fun (d, _, _) -> be16 d 34 = p) got in
  compare_frames (List.concat_map (to_netvm ~nat:fl.nat) l) (of_port fl.nat);
  compare_frames (List.concat_map (to_netvm ~nat:fl_b.nat) l_b) (of_port fl_b.nat);
  compare_stream fl got; compare_stream fl_b got;
  settled w w.a; settled w w.b;
  verdict "two clients at once: %d and %d frames -> %d frames (%d GSO)" (List.length l) (List.length l_b) (List.length got) (descriptors got)

(* What core-tor-u's netfront wrote *)
let core_tor w (c : Wire.case) =
  let sent (f : Wire.frame) =
    let gso = match f.slots with
      | (r, _) :: (x, _) :: _ when u16 r 6 land extra_info <> 0 -> u16 x 2
      | _ -> 0 in
    { d = String.concat "" (List.map snd f.slots); gso; blank = false; f } in
  w.a.p.got <- [];
  let ports = Hashtbl.create 4 in (* the client's, and what the NAT made of each *)
  let want = ref [] in
  List.iter (fun push_ ->
      List.iter (fun f -> if not (transmit ~keep_ids:true w.a.p f) then failwith "the ring is full") push_;
      push w.a.p;
      turn w;
      List.iter (fun f ->
          let s = sent f in
          if be16 s.d 12 = 0x0800 then begin
            if not (ipv4_ok s.d && tcp_ok s.d) then bad "a wrong checksum in the capture";
            let sport = be16 s.d 34 in
            if Char.code s.d.[47] land 2 <> 0 then
              (* marshalled anew, options and all: only its port is wanted *)
              match List.find_opt (fun (r : Nv.skb) -> be32 r.data 38 = be32 s.d 38 && Char.code r.data.[47] = 2) w.read with
              | Some r -> Hashtbl.replace ports sport (be16 r.data 34); want := (r.data, r.flags, r.gso_size) :: !want
              | None -> bad "the netvm got no SYN"
            else
              match Hashtbl.find_opt ports sport with
              | Some nat -> want := List.rev_append (to_netvm ~nat s) !want
              | None -> bad "a frame before its SYN"
          end) push_) c.batches;
  let l = List.map sent (List.concat c.batches) in
  record c.name (List.rev w.read);
  let got = netvm_got w in
  compare_frames (List.rev !want) got;
  (* the payload of each connection *)
  let payloads frames port =
    String.concat "" (List.filter_map (fun (d, _, _) -> if be16 d 34 = port then Some (String.sub d (headers d) (payload d)) else None) frames) in
  let tcp = List.filter (fun s -> be16 s.d 12 = 0x0800) l in
  let bytes = ref 0 in
  Hashtbl.iter (fun sport nat ->
      let p = payloads (List.map (fun s -> (s.d, 0, 0)) tcp) sport in
      bytes := !bytes + String.length p;
      if payloads got nat <> p then bad "the bytes of the connection from port %d differ" sport) ports;
  let arps = List.length l - List.length tcp and replies = List.length (List.filter (fun f -> be16 (bytes_of f) 12 = 0x0806) w.a.p.got) in
  if arps > 0 && replies = 0 then bad "no answer to its ARP requests";
  settled w w.a;
  verdict "%s: %d frames (%d GSO, %d slots) -> %d frames (%d GSO, gso_size %s), %d bytes" c.name (List.length l)
    (List.length (List.filter (fun s -> s.gso > 0) l)) (slots l) (List.length got) (descriptors got) (sizes got) !bytes

(* ---- the cost ---- *)

let bench () =
  let gso = !arg_payload > 1448 in
  let w = make_world ~client_gso:(not !arg_off) () in
  let fl = to_server w ~sport:33000 in
  let n = !arg_payload in
  (* the headers in the linear area, the payload in page fragments *)
  let frame () =
    let d = data { fl with off = 0 } n in
    lay_out ~gso_size:(if gso then 1448 else 0) [ (66, headers d); (0, n) ] (blank d) in
  let f = frame () in
  let per_push = !arg_push * n in
  let pushes = max 1 (!arg_mb * 1048576 / per_push) in
  let got = ref 0 in
  let run k =
    for _ = 1 to k do
      for _ = 1 to !arg_push do if not (transmit w.a.p f) then failwith "the client's ring is full" done;
      push w.a.p;
      turn w;
      got := !got + List.length w.read;
      w.read <- []
    done in
  run (max 1 (pushes / 10));
  reset_acct ();
  got := 0;
  let g0 = Gc.quick_stat () in
  run pushes;
  let g1 = Gc.quick_stat () in
  settled w w.a;
  if !problems <> [] then failwith (List.hd !problems);
  let mb = float (pushes * per_push) /. 1048576. in
  let fw = St.per_dom.(dom_fw) in
  let pm x = float x /. mb in
  Printf.printf
    "upload, --client-gso %s, netvm %s, %d-byte payloads (%d slots), %d a push: per MB: client frames %.1f, uplink frames %.1f, copy ops %.0f, copy hypercalls %.1f, notifies %.1f, wakes %.1f, grants %.0f, words %.0f (promoted %.0f), ns %.0f (noisy)\n%!"
    (if !arg_off then "off" else "on") (if !arg_nogso then "without GSO" else "with GSO") n (List.length f.slots) !arg_push
    (pm (pushes * !arg_push)) (pm !got) (pm fw.St.gnt_copy) (pm fw.St.gnt_copy_calls) (pm fw.St.notify)
    (pm deliveries.(dom_fw)) (pm fw.St.grant_access) (mw.(dom_fw) /. mb)
    ((g1.Gc.promoted_words -. g0.Gc.promoted_words) /. mb)
    (Int64.to_float t_ns.(dom_fw) /. mb)

(* Without --client-gso the client is told to send no GSO frame, and the
   netvm gets none, whatever it takes *)
let option_off () =
  let base = grants () in
  let w = make_world ~client_gso:false () in
  let offered = xs_read (client_back dom_a ^ "/feature-gso-tcpv4") in
  if offered <> "0" then bad "feature-gso-tcpv4 = %s" offered;
  let uplink = (Option.get w.router.uplink).net in
  if N.max_gso_frame uplink <> 0 || N.max_frame_size uplink <> mtu + 14 then bad "it would send GSO frames";
  let fl = to_server w ~sport:32000 in
  through w "--client-gso off: feature-gso-tcpv4 = 0 for the client; its ordinary frames" fl
    [ List.init 20 (fun _ -> aggregate ~gso:1448 fl (1 + int 1448)) ];
  netvm_leaves w;
  settled w w.a;
  if grants () <> base + idle_uplink then bad "%d pages with the netvm that left" (grants () - base - idle_uplink);
  verdict "its uplink taken down"

let () =
  Arg.parse (Arg.align speclist) (fun a -> anon := !anon @ [ a ]) "upload_replay.exe [options] CAPTURE";
  Logs.set_level (Some Logs.Error);
  Logs.set_reporter (Logs.format_reporter ());
  Random.init 1;
  if !arg_bench then (bench (); exit 0);
  let capture = match !anon with [ c ] -> read_capture ~format:tx_format c | _ -> failwith "a capture, please" in
  Printf.printf "the netvm %s and %s; client B %s\n" (if !arg_nogso then "takes no GSO frames" else "takes GSO frames")
    (if !arg_noblank then "no blank checksums but in those" else "blank checksums") (if !arg_clnogso then "takes no GSO frames" else "takes GSO frames");
  option_off ();
  let base = grants () in
  let w = make_world ~client_gso:true () in
  let offered = xs_read (client_back dom_a ^ "/feature-gso-tcpv4") in
  check (Printf.sprintf "--client-gso on: feature-gso-tcpv4 = %s for the client" offered) (offered = "1");
  bulk w;
  List.iter (core_tor w) capture;
  every_size w;
  slow_path w;
  dropped w;
  client_to_client w;
  limits w;
  blocked w ~base;
  together w;
  (* the pages for what it sends are kept: 128 for ordinary frames, two in a
     page, and 128 for GSO frames *)
  let n = grants () - base - idle_uplink in
  if n > 256 then bad "more than 256";
  verdict "%d pages granted to the netvm for sending, 256 for receiving and two rings" n;
  replaced w ~base;
  if !arg_out <> "" then
    write_capture ~format:tx_format !arg_out
      (List.rev_map (fun (name, l) -> { name; batches = List.map (fun (s : Nv.skb) -> [ { slots = s.slots } ]) l }) !recorded);
  Printf.printf "SUMMARY %d passed, %d failed\n" !passes !failures;
  exit (if !failures = 0 then 0 else 1)
