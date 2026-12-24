(* The firewall with its neighbours, all over the simulated Xen: its netvm,
   which reads the uplink's transmit ring slot by slot as Linux's
   xen-netback does (linux_netback.ml) and answers it, and two client qubes
   (linux_netfront.ml).

   The firewall connects to all of them as it does on Xen: its dispatcher's
   own connect and add_client, over the keys the other sides and dom0 write
   in xenstore. Then what a client sends, and the results of a test. *)

open Wire
open Linux_netfront
open Domains
module N = Dispatcher.Netif
module Nv = Linux_netback

let dom_nv = 0 and dom_fw = 1 and dom_a = 2 and dom_b = 3 and dom_nv2 = 4 and dom_b2 = 5 and dom_b3 = 6 and dom_b4 = 7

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

type client = {
  p : Linux_netfront.t;
  ip : Ipaddr.V4.t;
  mac : Macaddr.t;
  mutable reading : bool; (* takes what it gets; else its receive ring fills *)
}

type world = {
  config : Dao.network_config;
  router : Dispatcher.t;
  a : client;
  mutable b : client;
  mutable nv : Nv.t;
  mutable read : Nv.skb list; (* what the netvm got, newest first *)
  mutable answering : bool;
  mutable unanswered : string array; (* slots it has read and not answered *)
  dns : (Udp_packet.t * string) Lwt_mvar.t; (* the answers to the firewall's own queries *)
}

let grants () = let s = St.per_dom.(dom_fw) in s.St.grant_access - s.St.end_access

(* what an uplink has granted to its netvm before it sends anything: 256
   pages to receive in and the two rings *)
let idle_uplink = 258

let xs_write_key k v = Linux_netfront.now (Xen_os.Xs.write None k v)
let xs_write dir l = List.iter (fun (k, v) -> xs_write_key (dir ^ "/" ^ k) v) l
let xs_read path = Linux_netfront.now (Xen_os.Xs.read None path)

let client_back dom = Printf.sprintf "backend/vif/%d/0" dom

(* Domain [dom] is our netvm from now on, in the order in which Xen and Linux
   do it: dom0 makes the device, the netvm's backend writes what it can do and
   only then waits for the frontend (state 2), and is connected once that is
   (4). With what replace_uplink and the unikernel's main do about it. It takes
   GSO frames with [gso], and blank checksums in ordinary frames with [blank]. *)
let netvm_arrives ~gso ~blank ~dom config (router : Dispatcher.t) =
  let back = Printf.sprintf "/local/domain/%d/backend/vif/%d/0" dom dom_fw in
  let writes dir l = set_dom dom_fw; xs_write dir l; run_until_idle () in
  xs_write_key "domid" (string_of_int dom_fw);
  set_dom dom_fw;
  let connecting =
    Lwt.bind (Dispatcher.wait_fresh_vif ()) (fun (devid, backend) ->
        Dispatcher.connect ~client_gso:router.client_gso ~devid ~backend config) in
  writes back [ ("state", "1") ];
  writes "device/vif/0" [ ("backend-id", string_of_int dom); ("mac", Macaddr.to_string mac_fu); ("backend", back) ];
  writes back
    ([ ("feature-rx-copy", "1"); ("feature-sg", "1") ]
     @ (if gso then [ ("feature-gso-tcpv4", "1") ] else [])
     @ if blank then [ ("feature-ipv6-csum-offload", "1") ] else []);
  writes back [ ("state", "2") ];
  writes back [ ("state", "4") ];
  let uplink = Linux_netfront.now connecting in
  if N.peer_takes_csum_blank uplink.net <> blank then bad "the uplink came up without knowing what its netvm can do";
  Linux_netfront.now (Dispatcher.update router ~config ~uplink:(Some uplink));
  let key k = xs_read ("device/vif/0/" ^ k) in
  let nv = Nv.attach ~dom ~front_dom:dom_fw
      ((Int32.of_string (key "tx-ring-ref"), Int32.of_string (key "rx-ring-ref")), key "event-channel") in
  set_dom dom_fw;
  router.uplink_lost <- false;
  Lwt_condition.broadcast router.uplink_connected ();
  nv

(* A client qube starts: dom0's keys and its frontend's, the firewall's own
   add_client, and its rules. It takes GSO frames with [gso], and blank
   checksums with [blank], as Linux's and Windows' frontends do. *)
let client_arrives router ~dom ~ip ~mac ~gso ?(blank = false)
    ?(serve = fun vif ip -> Dispatcher.add_client Mtime_clock.elapsed_ns (fun _ -> Lwt.return (Error (`Msg "no dns"))) [] ~router
        vif ip () ~cleanup_tasks:(Cleanup.create ())) rules =
  let p = Linux_netfront.create ~dom ~level:256 in
  let own = Printf.sprintf "/local/domain/%d/device/vif/0" dom and back = client_back dom in
  xs_write back [ ("frontend", own); ("frontend-id", string_of_int dom); ("online", "1"); ("state", "1") ];
  xs_write own
    ((if blank then [ ("feature-no-csum-offload", "0"); ("feature-ipv6-csum-offload", "1") ] else [])
     @ [ ("backend", back); ("backend-id", string_of_int dom_fw); ("mac", Macaddr.to_string mac); ("request-rx-copy", "1");
         ("feature-rx-notify", "1"); ("feature-sg", "1"); ("feature-gso-tcpv4", if gso then "1" else "0");
         ("tx-ring-ref", string_of_int p.tx_gref); ("rx-ring-ref", string_of_int p.rx_gref);
         ("event-channel", string_of_int p.port); ("state", "3") ]);
  set_dom dom_fw;
  Lwt.async (fun () -> Lwt.map (ignore : bool -> unit) (serve { Dao.ClientVif.domid = dom; device_id = 0 } ip));
  run_until_idle ();
  let module M = Qubes.DB.KeyMap in
  let iface = Option.get (Client_eth.lookup router.Dispatcher.clients ip) in
  iface#set_rules (List.fold_left (fun m (i, r) -> M.add (Printf.sprintf "%s/%04d" (Dao.db_root ip) i) r m) M.empty
                     (List.mapi (fun i r -> (i, r)) rules));
  refill p;
  { p; ip; mac; reading = true }

(* The netvm's answer to a request for an address: Qubes has it answer for every
   one but the firewall's own (proxy_arp) *)
let arp_reply d =
  if be16 d 20 <> 1 || String.sub d 38 4 = Ipaddr.V4.to_octets fw_ip then None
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
  List.iter (fun c -> if c.reading then begin take c.p; refill c.p end) [ w.a; w.b ];
  run_until_idle ();
  if slots <> [||] || taken () <> before then turn w

(* What the firewall has pushed on a ring when it sends an event has to end
   where a frame ends. Its peer runs on another CPU and reads the ring at any
   time: Linux's netback disables the device for a frame without its end, and
   Linux's and Windows' frontends throw away what there is of it and take the
   rest for another one. *)
let looks = ref 0

let look w =
  let half ring ~size ~flags_at cons prod =
    let rec go i ~extra ~more =
      if i = prod then extra || more
      else
        let at = 64 + (size * (i land 255)) in
        if extra then go (i + 1) ~extra:(Cstruct.get_uint8 ring (at + 1) land 1 <> 0) ~more
        else
          let flags = Cstruct.LE.get_uint16 ring (at + flags_at) in
          go (i + 1) ~extra:(flags land Linux_netfront.extra_info <> 0) ~more:(flags land Linux_netfront.more_data <> 0) in
    if cons <> prod then incr looks;
    go cons ~extra:false ~more:false in
  let word ring at = Int32.to_int (Cstruct.LE.get_uint32 ring at) in
  if half w.nv.ring ~size:12 ~flags_at:6 w.nv.taken (word w.nv.ring 0) then bad "half a frame pushed to the netvm";
  List.iter (fun { p; _ } ->
      Option.iter (fun page ->
          let ring = Io_page.to_cstruct page in
          if half ring ~size:8 ~flags_at:4 p.Linux_netfront.rx_cons (word ring 8) then bad "half a frame pushed to a client")
        (Xen_os.Xen.granted p.Linux_netfront.rx_gref)) [ w.a; w.b ]

let deliver = !Xen_os.Eventchn.deliver

(* at each event of the firewall's, in the world made last *)
let look_at_events w =
  Xen_os.Eventchn.deliver := (fun q ->
      if !Xen_os.Stats.current = dom_fw then look w;
      deliver q)

(* a neighbour, the netvm unless said, asks for the firewall's address *)
let arp_request ?(mac = mac_nvb) ?(ip = netvm_ip) () =
  let b = Bytes.make 42 '\000' in
  Bytes.fill b 0 6 '\xff'; Bytes.blit_string (Macaddr.to_octets mac) 0 b 6 6;
  set16 b 12 0x0806; set16 b 14 1; set16 b 16 0x0800; set16 b 18 0x0604; set16 b 20 1;
  Bytes.blit_string (Macaddr.to_octets mac) 0 b 22 6; Bytes.blit_string (Ipaddr.V4.to_octets ip) 0 b 28 4;
  Bytes.blit_string (Ipaddr.V4.to_octets fw_ip) 0 b 38 4;
  Bytes.to_string b

let make_world ~gso ~blank ~b_gso ?(b_blank = false) ~client_gso () =
  Xen_os.Xs.reset ();
  let config = { Dao.from_cmdline = true; netvm_ip; our_ip = fw_ip; dns = ip "10.139.1.1"; dns2 = ip "10.139.1.2" } in
  set_dom dom_fw;
  let clients = Linux_netfront.now (Client_eth.create config) in
  Nat_table.seed_hash 0x2545f491;
  let nat = My_nat.create ~max_entries:5000 in
  let router = Dispatcher.create ~client_gso ~config ~clients ~nat ~uplink:None in
  let dns = Lwt_mvar.create_empty () in
  Lwt.async (fun () -> Dispatcher.uplink_listen Mtime_clock.elapsed_ns dns router);
  let nv = netvm_arrives ~gso ~blank ~dom:dom_nv config router in
  let a = client_arrives router ~dom:dom_a ~ip:a_ip ~mac:mac_a ~gso:true [ "action=drop proto=tcp dstports=25-25"; "action=accept" ] in
  let b = client_arrives router ~dom:dom_b ~ip:b_ip ~mac:mac_b ~gso:b_gso ~blank:b_blank [ "action=accept" ] in
  let w = { config; router; nv; a; b; read = []; answering = true; unanswered = [||]; dns } in
  look_at_events w;
  turn w;
  w

(* The uplink is taken down as replace_uplink has it done: told to stop, and
   disconnected all the same if it has not in 5 s (here: once nothing is left
   to do). Whether it stopped. *)
let netvm_leaves w =
  let r = w.router in
  let old = Option.get r.uplink in
  set_dom dom_fw;
  let stopped = Lwt_condition.wait r.uplink_disconnected in
  r.uplink_lost <- true;
  Lwt_condition.broadcast r.uplink_disconnect ();
  turn w;
  let ok = not (Lwt.is_sleeping stopped) in
  if not ok then begin
    Lwt.cancel stopped;
    set_dom dom_fw;
    Lwt.async (fun () -> Lwt.catch (fun () -> Dispatcher.disconnect_uplink old) (fun _ -> Lwt.return_unit));
    turn w
  end;
  r.uplink <- None;
  ok

(* The client qube shuts down: its frontend closes, and then its pages are
   nobody's any more. What the firewall does about a state it does at once,
   within the write. *)
let client_leaves w c =
  c.reading <- false;
  let own = Printf.sprintf "/local/domain/%d/device/vif/0" c.p.dom in
  List.iter (fun state -> set_dom dom_fw; xs_write own [ ("state", state) ]; turn w) [ "5"; "6" ];
  set_dom c.p.dom;
  let ended g = ignore (Xen_os.Xen.Export.try_end_access ~release_ref:true g) in
  Hashtbl.iter (fun _ g -> ended g) c.p.tx_ref;
  Array.iter (Option.iter (fun (g, _) -> ended g)) c.p.rx_ref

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

(* a frame of the server's on the connection, as the netvm has it for the
   firewall *)
let down ?ip_options ?(seq = 9000) fl n =
  tcp_frame ?ip_options ~macs:(mac_fu, mac_nvb) ~src:server ~dst:fw_ip ~sport:443 ~dport:fl.nat ~seq ~ack:(fl.isn + 1) ~flags:0x10
    (String.init n stream)
