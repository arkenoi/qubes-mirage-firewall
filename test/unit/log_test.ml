(* What is dropped, and what is wrong, goes to the console in one line a minute
   for each kind and neighbour, however much of it comes: a console is slow, dom0
   writes it to a file, and the firewall serves everybody while it formats. The
   line names the packet, without its contents. The firewall with its
   neighbours: world.ml. *)

open Linux_netfront
open World
open Domains

let logged = ref []

let contains s sub =
  let n = String.length sub in
  let rec at i = i + n <= String.length s && (String.sub s i n = sub || at (i + 1)) in
  at 0

(* a frame as it is, from the start of a page *)
let raw d = { d; gso = 0; blank = false; f = lay_out ~flags:data_validated ~gso_size:0 [ (0, String.length d) ] d }

let macs_of (c : client) = (mac_fcb, c.mac)
let macs_nv = (mac_fu, mac_nvb)
let ipv4 ~macs ~src ~dst ~proto payload = List.hd (Wire.ipv4_frames ~macs ~src ~dst ~proto payload)

let arp ?(op = 1) ?(mac = mac_a) ~src ~dst (c : client) =
  let b = Bytes.of_string (arp_request ~mac ~ip:src ()) in
  Bytes.blit_string (Macaddr.to_octets c.mac) 0 b 6 6;
  Wire.set16 b 20 op;
  Bytes.blit_string (Ipaddr.V4.to_octets dst) 0 b 38 4;
  Bytes.to_string b

let times = 60

(* words the firewall allocates for each of these frames, sent [times] times *)
let flood send frame =
  reset_acct ();
  for _ = 1 to times do send frame done;
  mw.(dom_fw) /. float times

(* That one line has come since, which has all of [says], and nothing long *)
let one_line what says =
  (match !logged with
   | [ l ] ->
       List.iter (fun s -> if not (contains l s) then bad "%s: %S is not in %S" what s l) says;
       if String.contains l '\n' || String.length l > 300 then
         bad "%s: a line of %d bytes%s" what (String.length l) (if String.contains l '\n' then ", or rather lines" else "")
   | l -> bad "%s: %d lines, %d bytes" what (List.length l) (List.fold_left (fun a l -> a + String.length l) 0 l));
  logged := []

let () =
  Logs.set_level ~all:true (Some Logs.Warning);
  let report _ _ ~over k msgf = msgf @@ fun ?(header = "") ?tags:_ fmt ->
    Format.kasprintf (fun s -> logged := (header ^ " " ^ s) :: !logged; over (); k ()) fmt in
  Logs.set_reporter { Logs.report };

  let line = Fw_utils.limited () in
  let printed = ref [] in
  let at s = Fw_utils.limited_log line ~now:(Int64.of_float (s *. 1e9)) (fun n -> printed := (s, n) :: !printed) in
  List.iter at [ 100.; 101.; 102.; 159.9; 160.; 200.; 300. ];
  if List.rev !printed <> [ (100., 0); (160., 3); (300., 1) ] then bad "%d lines" (List.length !printed);
  let kinds = Fw_utils.drops () in
  for i = 1 to 1000 do Fw_utils.(limited_log (of_kind kinds (string_of_int i))) ~now:1L ignore done;
  if Hashtbl.length kinds > 65 then bad "%d kinds are remembered" (Hashtbl.length kinds);
  verdict "a line a minute, with the number of those left out; what is remembered has a bound";

  let w = make_world ~gso:true ~blank:true ~b_gso:true ~client_gso:false () in
  let from c frame = send w c [ raw frame ] in
  let netvm frame = Nv.send w.nv frame; turn w in
  let addr = Ipaddr.V4.to_string in
  let multicast = ip "224.0.0.1" and elsewhere = ip "10.9.9.9" in
  let datagram ?src (c : client) dst n =
    let src = Option.value src ~default:c.ip in
    ipv4 ~macs:(macs_of c) ~src ~dst ~proto:17 (Wire.udp ~src ~dst ~sport:4000 ~dport:5353 (String.make n 'x')) in
  if !logged <> [] then bad "logged before anything happened: %s" (String.concat "; " !logged);
  logged := [];
  (* what an ordinary datagram costs, for comparison *)
  from w.a (datagram w.a server 1400);
  let ordinary = flood (from w.a) (datagram w.a server 1400) in

  let costs = ref [] in
  let each what c frame says =
    costs := (what, flood (from c) frame) :: !costs;
    one_line what (addr c.ip :: says) in
  List.iter (fun c ->
      each "a TCP header that cannot be read" c
        (ipv4 ~macs:(macs_of c) ~src:c.ip ~dst:server ~proto:6 (String.make 1480 '\000'))
        [ "Ignored unknown IPv4 message"; "Failed to parse TCP packet"; "protocol 6"; addr server; "1500 bytes" ];
      each "a datagram to a group" c (datagram c multicast 1400)
        [ "Failed to add NAT rewrite rule"; "UDP"; addr c.ip ^ ":4000"; addr multicast ^ ":5353"; "1428 bytes" ];
      each "a wrong source" c (datagram ~src:elsewhere c server 1400)
        [ "Incorrect source IP " ^ addr elsewhere ];
      each "less than an Ethernet header" c (String.make 10 '\xff') [ "Invalid Ethernet frame" ];
      each "ARP that cannot be read" c (String.sub (arp ~src:c.ip ~dst:fw_ip c) 0 20) [ "Ignored unknown ARP message" ];
      each "ARP with another's MAC" c (arp ~op:2 ~src:fw_ip ~dst:fw_ip c) [ "incorrect update"; addr fw_ip; "should be" ];
      each "ARP with another's address" c (arp ~op:2 ~src:elsewhere ~dst:fw_ip c) [ "incorrect update"; "unexpected IP" ])
    [ w.a; w.b ];
  let pieces id = Wire.ipv4_frames ~id ~link:100 ~macs:(macs_of w.a) ~src:a_ip ~dst:server ~proto:17 (String.make 1500 'x') in
  for id = 1 to times do send w w.a (List.map raw (pieces id)) done;
  one_line "a packet in too many fragments" [ "dropped an IPv4 fragment"; addr a_ip; "more than 16" ];
  verdict "a client's bad packets: a line for each kind and client, which says who, to whom, what and why";

  let c = client_arrives w.router ~dom:dom_b2 ~ip:(ip "10.137.0.22") ~mac:(mac "00:16:3e:5e:6c:16") ~gso:false
      [ "action=accept dsthost=no-such-name.example"; "action=drop" ] in
  w.b <- c;
  turn w;
  let rule = flood (from c) (datagram c server 1400) in
  one_line "a rule whose name cannot be resolved" [ "no-such-name.example" ];
  costs := ("a rule whose name cannot be resolved", rule) :: !costs;
  verdict "a rule that names a host which cannot be resolved: one line";

  (* neighbours to whom nothing can be sent, for what [writev] says *)
  let broken other writev : Fw_utils.interface = object
    method my_mac = mac_fcb
    method max_frame_size = 1514
    method max_gso_frame = 0
    method mtu = 1500
    method my_ip = fw_ip
    method other_ip = other
    method writev ?size:_ ?gso_size:_ ?csum:_ _ fill = writev fill
    method write_ipv4 ~csum:_ ~gso_size:_ ~len:_ _ = Lwt.return_unit
    method takes_csum_blank = false
    method takes_gso_blank = false
    val drops = Fw_utils.drops ()
    method drops = drops
  end in
  let no_device _ = Lwt.fail_with "no such device" in
  let no_room fill = ignore (fill (Cstruct.create 10)); Lwt.return_unit in
  List.iter (fun (dst, writev, why) ->
      let iface = broken dst writev in
      let udp = Udp_packet.{ src_port = 4000; dst_port = 5353 } in
      let header = Ipv4_packet.{ src = server; dst; id = 1; off = 0x4000; ttl = 64; proto = 17; options = Cstruct.empty } in
      for _ = 1 to times do
        Lwt.async (fun () -> Dispatcher.transmit_ipv4 ~gso_size:0 (`IPv4 (header, `UDP (udp, Cstruct.create 100))) iface)
      done;
      one_line "a packet that cannot be sent" [ "Failed to write packet to " ^ addr dst; why ])
    [ (a_ip, no_device, "no such device"); (b_ip, no_device, "no such device");
      (a_ip, no_room, "would_fragment"); (b_ip, no_room, "would_fragment") ];
  verdict "packets that cannot be sent: a line for each neighbour";

  let outside what frame says =
    costs := (what, flood netvm frame) :: !costs;
    one_line what says in
  let from_server ~src ~proto payload = ipv4 ~macs:macs_nv ~src ~dst:fw_ip ~proto payload in
  outside "a header from outside that cannot be read" (from_server ~src:server ~proto:6 (String.make 1480 '\000'))
    [ "Ignored unknown IPv4 message from uplink"; "Failed to parse TCP packet"; addr server; addr fw_ip ];
  outside "a client's address from outside" (from_server ~src:a_ip ~proto:17 (Wire.udp ~src:a_ip ~dst:fw_ip ~sport:1 ~dport:2 (String.make 1400 'x')))
    [ "internal source"; addr a_ip ^ ":1" ];
  verdict "what comes from outside: a line for each kind";

  (* --logs=*:info *)
  Logs.set_level ~all:true (Some Logs.Info);
  w.b <- w.a;
  each "a question for our address" w.a (arp ~src:a_ip ~dst:fw_ip w.a) [ "who-has " ^ addr fw_ip; "responding" ];
  each "a question for its own address" w.a (arp ~src:elsewhere ~dst:a_ip w.a) [ "who-has"; "own IP" ];
  each "an address as expected" w.a (arp ~op:2 ~mac:mac_fcb ~src:fw_ip ~dst:fw_ip w.a) [ "as expected" ];
  (* "as expected" has had its line of this minute *)
  each "an update for an address in .1" w.a (arp ~op:2 ~mac:mac_fcb ~src:(ip "10.9.9.1") ~dst:fw_ip w.a) [ "10.9.9.1 is invalid"; "#5022" ];
  verdict "ARP at the level info: a line for each kind";

  Logs.set_level ~all:true (Some Logs.Warning);
  (* no uplink, and not because the netvm is restarting *)
  ignore (netvm_leaves w);
  w.router.uplink_lost <- false;
  logged := [];
  costs := ("a datagram while there is no netvm", flood (from w.a) (datagram w.a server 1400)) :: !costs;
  one_line "a datagram while there is no netvm" [ "not connected to us"; addr netvm_ip ];
  for _ = 1 to times do
    ignore (Dispatcher.send_dns_client_query w.router ~src_port:4000 ~dst:server ~dst_port:53 "question")
  done;
  one_line "a DNS question while there is no netvm" [ "No uplink interface" ];
  verdict "while there is no netvm: a line for each kind";

  List.iter (fun (what, words) ->
      Printf.printf "%8.0f words for each frame: %s\n" words what;
      if words > 3. *. ordinary then bad "%s: %.0f words" what words)
    (List.rev !costs);
  verdict "a packet that is dropped takes no more than three times the memory of one that is forwarded (%.0f words)" ordinary;
  Printf.printf "SUMMARY %d passed, %d failed\n" !passes !failures;
  if !failures > 0 then exit 1
