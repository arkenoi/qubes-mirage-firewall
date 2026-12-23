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

   The neighbours, and how the firewall connects to them: world.ml.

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
open World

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

(* Netif.min_gso_size: a peer is not left more segments to make than this
   allows it *)
let min_whole = 536

(* the neighbours, as the arguments have them *)
let netvm_arrives ~dom config router =
  netvm_arrives ~gso:(not !arg_nogso) ~blank:(not !arg_noblank) ~dom config router
let make_world ~client_gso () =
  make_world ~gso:(not !arg_nogso) ~blank:(not !arg_noblank) ~b_gso:(not !arg_clnogso) ~client_gso ()
let netvm_leaves w = if not (netvm_leaves w) then bad "the uplink did not stop"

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

(* NETRXF_data_validated, whose value on the transmit ring is another *)
let rx_validated = 1

(* to client B, which has no NAT entry: always the slow path's, which says
   nothing of the checksums it computes, but every frame with a descriptor
   is flagged data_validated *)
let to_b s =
  let d = translated ~macs:(mac_b, mac_fcb) ~routed:false s.d in
  if not (aggregated s) then [ (d, 0, 0) ]
  else if whole s && not !arg_clnogso then [ (d, rx_validated, mss s) ]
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

(* Frames of client A's with no hop left, of a connection that the NAT table
   has: dropped, and nothing changes for the others. Each of them had the
   connection given a new port, by draws that only a port in use for the same
   server could end: A then got the answers to client B's connections. *)
let expired w =
  let fl = to_server w ~sport:36500 in
  let theirs = List.init 64 (fun k -> to_server w ~sport:(36501 + k) ~from:(fun w -> w.b)) in
  let said = ref 0 and level = Logs.level () and reporter = Logs.reporter () in
  Logs.set_level (Some Logs.Warning);
  Logs.set_reporter { Logs.report = (fun _ _ ~over k msgf -> incr said; over (); msgf (fun ?header:_ ?tags:_ fmt ->
      Format.ikfprintf (fun _ -> k ()) Format.str_formatter fmt)) };
  for _ = 1 to 20 do send w w.a (List.init 20 (fun _ -> linux (data ~ttl:0 { fl with off = 0 } 10))) done;
  Logs.set_reporter reporter;
  Logs.set_level level;
  if !said > 0 then bad "%d messages of them in the log" !said;
  if netvm_got w <> [] then bad "sent on";
  settled w w.a;
  send w w.a [ linux (data fl 100) ];
  (match netvm_got w with
   | [ (d, _, _) ] -> if be16 d 34 <> fl.nat then bad "the connection has port %d now, not %d" (be16 d 34) fl.nat
   | l -> bad "the frame after them: %d arrive" (List.length l));
  w.a.p.got <- []; w.b.p.got <- [];
  List.iter (fun t -> Nv.send w.nv (down t 10)) theirs;
  turn w;
  let a = List.length w.a.p.got and b = List.length w.b.p.got in
  if (a, b) <> (0, 64) then bad "of 64 frames for client B's connections B gets %d, A %d" b a;
  w.a.p.got <- []; w.b.p.got <- [];
  verdict "400 frames of a connection with no hop left: dropped without a word, and it and 64 others keep their ports"

(* What client A sends with client B's address, on a connection of B's that
   the NAT table has: nothing of it goes on, aggregated or not. *)
let in_anothers_name w =
  let theirs = to_server w ~sport:37500 ~from:(fun w -> w.b) in
  let spoofed = { theirs with from = { w.a with ip = b_ip } } in
  send w w.a [ aggregate ~gso:1448 spoofed 20000; linux (data spoofed 100) ];
  let got = netvm_got w and at_b = b_got w in
  if got <> [] || at_b <> [] then bad "%d frames sent on" (List.length got + List.length at_b);
  settled w w.a;
  through w "another client's connection, after frames in that client's name" theirs [ [ aggregate ~gso:1448 theirs 65160 ] ]

(* A segment size for which these headers leave no room on the link: the slow
   path cuts smaller segments. *)
let narrower w =
  let fl = to_server w ~options:(timestamps ^ sack 2) ~sport:35010 in
  let l = List.map (fun (df, n) -> aggregate ~gso:1448 ~df fl n) [ (true, 20 * 1448); (false, 10000) ] in
  through w "segments of 1,448 bytes behind two SACK blocks, and 1,428 fit" fl ~kind:Slow [ l ];
  let fl = to_server w ~sport:35011 in
  through w "segments of 1,448 bytes behind IPv4 options, and 1,444 fit" fl ~kind:Slow
    [ [ aggregate ~gso:1448 ~ip_options:"\001\001\001\000" fl (20 * 1448) ] ]

(* The netvm of the command line's configuration as a client of the
   firewall's, once there is no uplink: a frame for it goes in one piece as
   for the uplink, but with its checksum complete and flagged so, for a
   client that takes no blank ones. *)
let netvm_is_a_client w =
  w.router.uplink_lost <- false;
  w.b <- client_arrives w.router ~dom:dom_b2 ~ip:netvm_ip ~mac:mac_nvb ~gso:true [ "action=accept" ];
  let fl = connect w (flow w.a server ~sport:42000 ~dport:443) in
  (match b_got w with
   | [ (d, _, _) ] when be32 d 38 = fl.isn -> fl.nat <- be16 d 34
   | l -> bad "%d frames for the SYN" (List.length l));
  let whole = aggregate ~gso:1448 fl 65160 in
  let small = linux (data fl 100) in
  send w w.a [ whole; small ];
  let as_sent s = translated ~macs:(mac_nvb, mac_fcb) ~src:fw_ip ~sport:fl.nat s.d in
  let got = b_got w in
  compare_frames [ (as_sent whole, rx_validated, 1448); (as_sent small, 0, 0) ] got;
  settled w w.a;
  verdict "a netvm that is a client of the firewall's: a frame of %d bytes in one piece, both checksums right" (String.length whole.d)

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
  let released = before - grants () and left = grants () - base in
  if left <> 0 then bad "%d pages still shared with it" left;
  verdict "the netvm goes away: %d and %d frames of two clients answered, and more after them; %d pages taken back" l l_b released;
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
  Xen_os.Eventchn.deliver := World.deliver; (* without the look at the rings, which would be in the figures *)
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
  if grants () <> base then bad "%d pages still shared with the netvm that left" (grants () - base);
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
  (* cases that came later: what they draw at random leaves the capture as
     it was *)
  expired w;
  in_anothers_name w;
  narrower w;
  netvm_leaves w;
  netvm_is_a_client w;
  expired (make_world ~client_gso:false ());
  Printf.printf "SUMMARY %d passed, %d failed\n" !passes !failures;
  exit (if !failures = 0 then 0 else 1)
