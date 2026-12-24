(* What the firewall sends to a Windows client has to be taken by Windows'
   network driver, all of it: downloads as a Linux netvm hands them over, one
   segment a frame or merged up to 64 KB, what another client sends, and
   packets longer than the link that are no TCP.

   The driver (windows_rx.ml) cuts an aggregated frame into its segments, or
   one segment off its front, and leaves the TCP checksum of the whole frame
   in every piece. It makes that anew only if the frame is flagged
   data_validated, and without the flag it finds the checksum of each piece
   wrong, so that no aggregated frame arrives and a download creeps along by
   single segments sent again. And it drops a frame that is longer than the
   link if no descriptor tells how to cut it, as none does for anything but
   TCP: such a packet has to come in IP fragments. A Linux netvm does both
   right; Linux's netfront takes the frames either way, so that no Linux
   client shows a fault of this kind.

   The client is played with every setting of the driver's that takes what a
   Linux netvm sends to it directly, with and without the features its
   frontend announces, and on links of other lengths. The firewall and its
   neighbours: world.ml. Each case has a world of its own. *)

open Wire
open World
module W = Windows_rx

(* The driver writes the checksum of a flagged frame's segments anew whatever
   the adapter's settings say, unless the registry has it not to
   (ReceiverCalculateChecksums). Only then, with neither checksum offloads nor
   a checksum value, is no segment that it cuts right, from whomever the frame
   came: not one of these. *)
let settings =
  let d = W.defaults in
  let no_checksums = { d with tcp_checksum = false; udp_checksum = false } in
  [ ("defaults", d); ("no large receive offload", { d with large = false; split = false });
    ("large receive offload without a split", { d with split = false });
    ("no TCP or UDP checksum offload", no_checksums); ("no checksum value", { d with checksum_value = false });
    ("no offload and no checksum value",
     { no_checksums with ip_checksum = false; checksum_value = false; large = false; split = false }) ]

(* What Windows' TCP gets of a connection's stream, whose byte 0 has sequence
   number [seq], from byte [from] up to [upto], with each of the settings:
   bytes that do not arrive, or not as they were sent, are problems *)
let all_arrives ?(link = mtu) ?(mac = mac_b) ?(from = 0) ~seq ~upto packets =
  let total = upto - from in
  List.iter (fun (name, o) ->
      let have = Bytes.make total '\000' in
      let pieces = List.concat_map (W.process ~mtu:link o ~mac) packets in
      let taken = List.filter W.accepted pieces in
      List.iter (fun { W.data = d; _ } ->
          let at = (be32 d (14 + ip_header d + 4) - seq - from) land 0xffff_ffff and n = payload d in
          if at + n > total || String.sub d (headers d) n <> String.init n (fun i -> stream (from + at + i)) then
            bad "%s: %d bytes at %d that were not sent" name n (from + at)
          else Bytes.fill have at n '\001') taken;
      let bytes = Bytes.fold_left (fun a c -> a + Char.code c) 0 have in
      if bytes <> total then
        bad "%s: %d of %d bytes arrive, %d of %d pieces refused" name bytes total
          (List.length pieces - List.length taken) (List.length pieces)) settings

(* the frames on the client's ring, as its driver polls them *)
let poll c = W.poll (List.concat_map (fun (f : frame) -> f.slots) (List.rev c.p.Linux_netfront.got))

let polled c =
  let packets, errors = poll c in
  if errors > 0 then bad "%d frames with an error" errors;
  packets

let aggregated = List.filter (fun (p : W.packet) -> p.mss > 0)

(* no frame longer than the link, and no segment of an aggregated one; nor
   any with more than [segment] bytes of payload, if that is given *)
let fit ?(segment = max_int) link =
  List.iter (fun (p : W.packet) ->
      let largest = if p.mss > 0 then p.mss else if segment < max_int then payload p.bytes else 0 in
      if largest > segment then bad "a segment of %d bytes, where the server's have %d" largest segment;
      if p.mss > 0 then begin
        if headers p.bytes + p.mss > link + 14 then bad "a frame to be cut into segments of %d bytes" (headers p.bytes + p.mss)
      end
      else if String.length p.bytes > link + 14 then bad "a frame of %d bytes" (String.length p.bytes))

(* The netvm's flags on an aggregated frame: its checksum is blank, as
   Linux's GRO leaves it; is complete and known to be right; or nothing is
   said of it. On an ordinary one: known to be right, or nothing. *)
type said = Blank | Validated | Nothing

(* The segments of each frame of a download *)
let runs = [ 1; 2; 3; 4; 7; 10; 17; 30; 44; 1; 45; 5; 2; 1 ]

(* The server's data on connection [fl], from [at] on (byte 0 is sequence
   number 9000), as the netvm has it for the firewall: in segments that fill a
   link of [link] bytes; up to where *)
let server_mss ~link ~ip_options ~options =
  min link mtu - 40 - String.length options - String.length (Option.value ip_options ~default:"")

let download w fl ?(link = mtu) ?(at = 0) ?df ~runs ~said ?ip_options ~options () =
  let mss = server_mss ~link ~ip_options ~options in
  List.fold_left (fun at segments ->
      (* the last segment of some is short, and pushed *)
      let short = if segments land 3 = 1 then min 517 (mss / 2) else 0 in
      let n = (segments * mss) - short in
      let d = tcp_frame ?df ?ip_options ~options ~id:(at / 1000) ~macs:(mac_fu, mac_nvb) ~src:server ~dst:fw_ip ~sport:443 ~dport:fl.nat
          ~seq:(9000 + at) ~ack:(fl.isn + 1) ~flags:(if short > 0 then 0x18 else 0x10) (String.init n (fun i -> stream (at + i))) in
      (match said, segments with
       | Blank, 1 | Validated, 1 -> Nv.send w.nv d
       | Nothing, 1 -> Nv.send ~flags:0 w.nv d
       | Blank, _ -> Nv.send ~flags:3 ~gso_size:mss w.nv (blank d)
       | Validated, _ -> Nv.send ~flags:1 ~gso_size:mss w.nv d
       | Nothing, _ -> Nv.send ~flags:0 ~gso_size:mss w.nv d);
      turn w;
      at + n) at runs

let client ~gso ~blank =
  match gso, blank with
  | true, true -> "Windows"
  | true, false -> "one that takes no blank checksums"
  | false, true -> "one that takes no aggregated frames"
  | false, false -> "one that takes neither"

(* what the client had of it: aggregated frames exactly if it takes them, and
   if they are of so many segments that its link would not carry them anyway *)
let as_it_takes_them ?(least = 2) ~gso ~runs packets =
  let n = List.length (aggregated packets) in
  if gso && n <> List.length (List.filter (fun k -> k >= least) runs) then bad "%d aggregated frames" n;
  if (not gso) && n > 0 then bad "%d aggregated frames for a client that takes none" n

(* A world whose client B is the one that Windows' driver is played for, on a
   link of [link] bytes, which its frontend says in xenstore if they are not
   1500; its clients and its netvm leave at the end, and the firewall has given
   back what it had granted: there is one grant table for all the worlds *)
let in_world ?(link = mtu) ~gso ~blank ~client_gso case =
  let w = make_world ~gso:true ~blank:true ~b_gso:gso ~b_blank:blank ~client_gso () in
  let clients = ref [ w.a; w.b ] in
  if link <> mtu then begin
    xs_write (Printf.sprintf "/local/domain/%d/device/vif/0" dom_b2) [ ("mtu", string_of_int link) ];
    w.b <- client_arrives w.router ~dom:dom_b2 ~ip:(ip "10.137.0.22") ~mac:(mac "00:16:3e:5e:6c:16") ~gso ~blank [ "action=accept" ];
    clients := w.b :: !clients;
    turn w
  end;
  case w;
  List.iter (client_leaves w) !clients;
  if not (netvm_leaves w) || grants () <> 0 then bad "%d grants left when all are gone" (grants ())

(* [server]: the link that the server takes the client's for; [held]: the
   client takes nothing before all of it is sent, more than its ring has room
   for *)
let downloads ?(link = mtu) ?(server = link) ?(held = false) ?least ?df ~gso ~blank ~said (way, options, ip_options) =
  let runs = if held then List.init (if gso then 20 else 10) (fun _ -> 44) else runs in
  in_world ~link ~gso ~blank ~client_gso:false (fun w ->
      let fl = to_server w ~sport:41000 ~from:(fun w -> w.b) in
      w.b.p.got <- [];
      w.b.reading <- not held;
      let upto = download w fl ~link:server ?df ~runs ~said ?ip_options ~options () in
      if held then begin w.b.reading <- true; turn w end;
      let packets = polled w.b in
      if link = mtu then as_it_takes_them ?least ~gso ~runs packets;
      (* the server's segments fit the whole path, larger ones may not fit a
         link behind the client; 536 for smaller ones (netvm_gso_size) *)
      fit ~segment:(max 536 (server_mss ~link:server ~ip_options ~options)) link packets;
      all_arrives ~link ~mac:w.b.mac ~seq:9000 ~upto packets);
  verdict "a download of %d frames%s, %s, aggregated ones %s, to %s%s%s%s" (List.length runs)
    (if df = Some false then " without don't-fragment" else "") way
    (match said with Blank -> "with a blank checksum" | Validated -> "validated" | Nothing -> "without a flag") (client ~gso ~blank)
    (if held then " that takes none before the last" else "")
    (if link <> mtu then Printf.sprintf " on a link of %d" link else "")
    (if server <> link then Printf.sprintf ", in segments for one of %d" server else "")

(* The same from another client of the firewall's, a Linux one, whose frames
   it takes aggregated with --client-gso *)
let from_a_client ~gso ~blank =
  in_world ~gso ~blank ~client_gso:true (fun w ->
      let fl = flow w.a b_ip ~sport:42000 ~dport:445 in
      w.b.p.got <- [];
      List.iter (fun segments -> send w w.a [ aggregate ~gso:1448 fl (segments * 1448) ]) runs;
      let packets = polled w.b in
      as_it_takes_them ~gso ~runs packets;
      fit mtu packets;
      all_arrives ~seq:(fl.isn + 1) ~upto:fl.off packets);
  verdict "%d frames of a Linux client's with --client-gso, to %s" (List.length runs) (client ~gso ~blank)

(* Xen refuses the copy into one of the client's pages, the [k]th from here
   on: the aggregated frame that it is for comes as an error, all of it, and
   the next two arrive *)
let refused k =
  in_world ~gso:true ~blank:true ~client_gso:false (fun w ->
      let fl = to_server w ~sport:41000 ~from:(fun w -> w.b) in
      let p = w.b.p in
      p.got <- [];
      Xen_os.Stats.fail_gref := (match p.rx_ref.((p.rx_cons + k) land 255) with Some (g, _) -> g | None -> failwith "no request");
      let from = download w fl ~runs:[ 10 ] ~said:Blank ~options:timestamps () in
      Xen_os.Stats.fail_gref := -1;
      let upto = download w fl ~at:from ~runs:[ 3; 1 ] ~said:Blank ~options:timestamps () in
      let packets, errors = poll w.b in
      if errors <> 1 || List.length packets <> 2 then
        bad "Windows' driver reads %d frames with an error and %d others, not one and the two sent after it" errors
          (List.length packets);
      if p.linux_errors <> [ "rx->offset 0, size -1" ] then bad "Linux's says: %s" (String.concat ", " p.linux_errors);
      p.linux_errors <- [];
      all_arrives ~seq:9000 ~from ~upto packets);
  verdict "the copy into page %d of an aggregated frame refused: that one is an error, and what follows it arrives" k

let bytes n = String.init n stream

(* A merged frame of the server's with a flag that a segment made of it must
   not repeat. Linux merges none of those: such a frame goes on as one frame or
   not at all, whatever its descriptor says. *)
let flagged ~gso (what, flags) =
  in_world ~gso ~blank:true ~client_gso:false (fun w ->
      List.iteri (fun i (mss, segments) ->
          let fl = to_server w ~sport:(41000 + i) ~from:(fun w -> w.b) in
          w.b.p.got <- [];
          let data = bytes (mss * segments) in
          Nv.send ~flags:1 ~gso_size:mss w.nv
            (tcp_frame ~options:timestamps ~macs:(mac_fu, mac_nvb) ~src:server ~dst:fw_ip ~sport:443 ~dport:fl.nat ~seq:9000
               ~ack:(fl.isn + 1) ~flags data);
          turn w;
          let short = mss * segments < 1448 in
          match polled w.b with
          | [ p ] when String.sub p.bytes (headers p.bytes) (payload p.bytes) = data && (p.mss = 0 || not short) -> ()
          | [] when not (short || gso) -> ()
          | l -> bad "%d segments of %d: %d frames, of %s bytes" segments mss (List.length l)
                   (String.concat ", " (List.map (fun (p : W.packet) -> string_of_int (payload p.bytes)) l)))
        [ (536, 2); (1448, 4) ]);
  verdict "a merged frame with %s set, to %s: not cut" what (client ~gso ~blank:true)

(* ---- packets that are longer than the link and no TCP ---- *)

let ids = ref 0

let packet ?ip_options ~macs ~src ~dst ~proto payload =
  incr ids;
  ipv4_frames ?ip_options ~id:!ids ~macs ~src ~dst ~proto payload

(* the client's packet to the server: the netvm's frames of it *)
let to_the_server ?ip_options w ~proto payload =
  w.read <- [];
  List.iter (Linux_netfront.send w.b.p) (packet ?ip_options ~macs:(mac_fcb, w.b.mac) ~src:w.b.ip ~dst:server ~proto payload);
  turn w;
  List.rev_map (fun (s : Nv.skb) -> s.data) w.read

(* a question of the client's, as the server has it *)
let question w ~proto payload =
  match to_the_server w ~proto payload with
  | [ d ] -> String.sub d 34 (String.length d - 34)
  | l -> bad "the netvm got %d frames of a question" (List.length l); String.make 8 '\000'

let answer ?ip_options w ~proto payload =
  List.iter (Nv.send w.nv) (packet ?ip_options ~macs:(mac_fu, mac_nvb) ~src:server ~dst:fw_ip ~proto payload);
  turn w

(* Each has the client sent a packet with [n] bytes of data, and is what that
   has to be there *)
let udp_answer ?ip_options w n =
  let q = question w ~proto:17 (udp ~src:w.b.ip ~dst:server ~sport:5000 ~dport:4500 "question") in
  answer ?ip_options w ~proto:17 (udp ~src:server ~dst:fw_ip ~sport:4500 ~dport:(be16 q 0) (bytes n));
  udp ~src:server ~dst:w.b.ip ~sport:4500 ~dport:5000 (bytes n)

let echo_reply w n =
  let q = question w ~proto:1 (echo ~typ:8 ~id:321 ~seq:1 "ping") in
  answer w ~proto:1 (echo ~typ:0 ~id:(be16 q 4) ~seq:1 (bytes n));
  echo ~typ:0 ~id:321 ~seq:1 (bytes n)

let from_client_a w n =
  let p = udp ~src:w.a.ip ~dst:w.b.ip ~sport:5000 ~dport:5001 (bytes n) in
  List.iter (Linux_netfront.send w.a.p) (packet ~macs:(mac_fcb, w.a.mac) ~src:w.a.ip ~dst:w.b.ip ~proto:17 p);
  turn w;
  p

(* around the link's length, and well beyond it *)
let sizes link = [ link - 28; link - 27; link - 24; link - 23; 4000; 20000 ]
let of_sizes l = String.concat ", " (List.map string_of_int l)

let long_ones ~gso ~link (what, sent) =
  in_world ~link ~gso ~blank:true ~client_gso:false (fun w ->
      List.iter (fun n ->
          w.b.p.got <- [];
          let whole = sent w n in
          let packets = polled w.b in
          fit link packets;
          List.iter (fun (name, o) ->
              let taken = List.filter W.accepted (List.concat_map (W.process ~mtu:link o ~mac:w.b.mac) packets) in
              match reassembled (List.map (fun (p : W.piece) -> p.data) taken) with
              | Some p when p = whole -> ()
              | Some p -> bad "%s: %d bytes: %s" name n (first_diff p whole)
              | None -> bad "%s: %d bytes do not arrive, %d of %d frames taken" name n (List.length taken) (List.length packets))
            settings) (sizes link));
  verdict "%s of %s bytes on a link of %d, to %s" what (of_sizes (sizes link)) link (client ~gso ~blank:true)

(* and those that the client sends itself *)
let datagram =
  ( "UDP datagrams", 17,
    (fun w n -> udp ~src:w.b.ip ~dst:server ~sport:5002 ~dport:4500 (bytes n)),
    fun p n -> udp ~src:fw_ip ~dst:server ~sport:(be16 p 0) ~dport:4500 (bytes n) )

let ping =
  ( "pings", 1,
    (fun _ n -> echo ~typ:8 ~id:321 ~seq:1 (bytes n)),
    fun p n -> echo ~typ:8 ~id:(be16 p 4) ~seq:1 (bytes n) )

let long_ones_out ?ip_options (what, proto, sent, as_translated) =
  in_world ~gso:true ~blank:true ~client_gso:false (fun w ->
      List.iter (fun n ->
          let l = to_the_server ?ip_options w ~proto (sent w n) in
          List.iter (fun d -> if String.length d > mtu + 14 then bad "%d bytes: a frame of %d" n (String.length d)) l;
          match reassembled l with
          | None -> bad "%d bytes do not arrive in %d frames" n (List.length l)
          | Some p ->
              let whole = as_translated p n in
              if p <> whole then bad "%d bytes: %s" n (first_diff p whole)) (sizes mtu));
  verdict "%s%s of %s bytes, from Windows to the server" what
    (if ip_options = None then "" else " with IP options") (of_sizes (sizes mtu))

(* The driver as it is played here takes what a Linux netvm sends to it, and
   of the same frame without a flag nothing where it cuts it *)
let model () =
  let n = 10 * 1448 in
  let d = tcp_frame ~options:timestamps ~macs:(mac_b, mac_nvb) ~src:server ~dst:b_ip ~sport:443 ~dport:41000 ~seq:9000 ~ack:1
      ~flags:0x10 (String.init n stream) in
  let packet flags bytes = { W.bytes; flags; mss = 1448 } in
  all_arrives ~seq:9000 ~upto:n [ packet 3 (blank d) ];
  all_arrives ~seq:9000 ~upto:n [ packet 1 d ];
  List.iter (fun (name, (o : W.options)) ->
      let whole = o.large && not o.split in
      if List.exists W.accepted (W.process o ~mac:mac_b (packet 0 d)) <> whole then bad "%s: a frame without a flag" name) settings;
  verdict "the driver takes an aggregated frame that is flagged, and one that is not only where it leaves it whole"

(* A frame without a flag has its checksum looked at by the driver, over all of
   its bytes. None is left without: where the netvm had looked at it, and where
   the firewall has made it. *)
let summed_once ~gso ~blank =
  in_world ~gso ~blank ~client_gso:false (fun w ->
      let all_flagged what =
        let packets = polled w.b in
        w.b.p.got <- [];
        if packets = [] then bad "no %s" what;
        List.iter (fun (p : W.packet) -> if p.flags = 0 then bad "%s of %d bytes without a flag" what (String.length p.bytes)) packets in
      List.iteri (fun i (what, said, runs, options) ->
          let fl = to_server w ~sport:(41000 + i) ~from:(fun w -> w.b) in
          w.b.p.got <- [];
          ignore (download w fl ~runs ~said ~options ());
          all_flagged what)
        [ ("a segment", Validated, [ 1 ], timestamps); ("a segment with two SACK blocks", Validated, [ 1 ], timestamps ^ sack 2);
          ("merged segments", Blank, [ 3 ], timestamps); ("merged segments with two SACK blocks", Blank, [ 3 ], timestamps ^ sack 2) ];
      ignore (udp_answer w 1200);
      all_flagged "a datagram");
  verdict "no segment or datagram is left to the driver to sum: to %s" (client ~gso ~blank)

let () =
  let both f = List.iter f [ true; false ] in
  let each f = both (fun gso -> both (fun blank -> f ~gso ~blank)) in
  let each_said f = List.iter f [ Blank; Validated; Nothing ] in
  let fast = ("on the fast path", timestamps, None) in
  let slow = ("with two SACK blocks", timestamps ^ sack 2, None) in
  let nops = "\001\001\001\001" in
  model ();
  each summed_once;
  each (fun ~gso ~blank ->
      List.iter (fun way -> each_said (fun said -> downloads ~gso ~blank ~said way)) [ fast; slow; ("with IP options", timestamps, Some nops) ];
      from_a_client ~gso ~blank);
  both (fun gso ->
      each_said (fun said ->
          downloads ~held:true ~gso ~blank:true ~said fast;
          (* a frame of 45 segments is too many fragments for some clients *)
          List.iter (downloads ~df:false ~gso ~blank:true ~said) [ fast; slow ];
          downloads ~df:false ~link:1400 ~server:mtu ~gso ~blank:true ~said slow;
          List.iter (fun link -> downloads ~link ~gso ~blank:true ~said fast) [ 1280; 1400; 9000 ];
          downloads ~link:1400 ~server:mtu ~gso ~blank:true ~said fast;
          (* two of these the link carries: they come as two frames, without a descriptor *)
          List.iter (downloads ~server:576 ~least:3 ~gso ~blank:true ~said) [ fast; slow ];
          (* a server behind a tunnel *)
          List.iter (downloads ~server:1400 ~gso ~blank:true ~said) [ fast; slow; ("with IP options", timestamps, Some nops) ]));
  List.iter refused [ 0; 2; 4 ];
  both (fun gso -> List.iter (flagged ~gso) [ ("URG", 0x30); ("RST", 0x14); ("SYN", 0x12) ]);
  both (fun gso ->
      let answers = ("UDP answers", fun w -> udp_answer w) in
      List.iter (fun link ->
          List.iter (long_ones ~gso ~link) [ answers; ("echo replies", echo_reply); ("another client's UDP datagrams", from_client_a) ])
        [ mtu; 1280; 1400; 1501 ];
      long_ones ~gso ~link:9000 answers;
      long_ones ~gso ~link:mtu ("UDP answers with IP options", fun w -> udp_answer ~ip_options:nops w));
  List.iter long_ones_out [ datagram; ping ];
  long_ones_out ~ip_options:nops datagram;
  if !looks = 0 then bad "nothing";
  verdict "whole frames on the rings at each of the firewall's events";
  Printf.printf "SUMMARY %d passed, %d failed\n" !passes !failures;
  exit (if !failures = 0 then 0 else 1)
