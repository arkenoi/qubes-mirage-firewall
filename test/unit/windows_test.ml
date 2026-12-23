(* What the firewall sends to a Windows client has to be taken by Windows'
   network driver, all of it: downloads as a Linux netvm hands them over, one
   segment a frame or merged up to 64 KB, and what another client sends.

   The driver (windows_rx.ml) cuts an aggregated frame into its segments, or
   one segment off its front, and leaves the TCP checksum of the whole frame
   in every piece. It makes that anew only if the frame is flagged
   data_validated, and without the flag it finds the checksum of each piece
   wrong, so that no aggregated frame arrives and a download creeps along by
   single segments sent again. Linux's netback flags all of them; Linux's
   netfront takes them either way, so that no Linux client shows a flag that
   is missing.

   The client is played with every setting of the driver's that takes what a
   Linux netvm sends to it directly, and with and without the features its
   frontend announces. The firewall and its neighbours: world.ml. Each case
   has a world of its own. *)

open Wire
open World
module W = Windows_rx

(* Without any offload and without a checksum value no segment that the
   driver cuts is right, from whomever the frame came: not one of these. *)
let settings =
  let d = W.defaults in
  [ ("defaults", d); ("no large receive offload", { d with large = false; split = false });
    ("large receive offload without a split", { d with split = false });
    ("no TCP checksum offload", { d with tcp_checksum = false }); ("no checksum value", { d with checksum_value = false }) ]

(* What Windows' TCP gets of [total] bytes of a connection's stream, from
   sequence number [seq] on, with each of the settings: bytes that do not
   arrive, or not as they were sent, are problems *)
let all_arrives ~seq ~total packets =
  List.iter (fun (name, o) ->
      let have = Bytes.make total '\000' in
      let pieces = List.concat_map (W.process o ~mac:mac_b) packets in
      let taken = List.filter W.accepted pieces in
      List.iter (fun { W.data = d; _ } ->
          let at = (be32 d (14 + ip_header d + 4) - seq) land 0xffff_ffff and n = payload d in
          if at + n > total || String.sub d (headers d) n <> String.init n (fun i -> stream (at + i)) then
            bad "%s: %d bytes at %d that were not sent" name n at
          else Bytes.fill have at n '\001') taken;
      let bytes = Bytes.fold_left (fun a c -> a + Char.code c) 0 have in
      if bytes <> total then
        bad "%s: %d of %d bytes arrive, %d of %d pieces refused" name bytes total
          (List.length pieces - List.length taken) (List.length pieces)) settings

(* the frames on the client's ring, as its driver polls them *)
let polled c =
  let packets, errors = W.poll (List.concat_map (fun (f : frame) -> f.slots) (List.rev c.p.Linux_netfront.got)) in
  if errors > 0 then bad "%d frames with an error" errors;
  packets

let aggregated = List.filter (fun (p : W.packet) -> p.mss > 0)

(* The netvm's flags on an aggregated frame: its checksum is blank, as
   Linux's GRO leaves it; is complete and known to be right; or nothing is
   said of it. On an ordinary one: known to be right, or nothing. *)
type said = Blank | Validated | Nothing

(* The segments of each frame of a download *)
let runs = [ 1; 2; 3; 4; 7; 10; 17; 30; 44; 1; 45; 5; 2; 1 ]

(* The server's data on connection [fl], from sequence number 9000 on, as
   the netvm has it for the firewall; how many bytes *)
let download w fl ~said ?ip_options ~options () =
  let mss = mtu - 40 - String.length options - String.length (Option.value ip_options ~default:"") in
  List.fold_left (fun at segments ->
      (* the last segment of some is short, and pushed *)
      let short = if segments land 3 = 1 then 517 else 0 in
      let n = (segments * mss) - short in
      let d = tcp_frame ?ip_options ~options ~id:(at / 1000) ~macs:(mac_fu, mac_nvb) ~src:server ~dst:fw_ip ~sport:443 ~dport:fl.nat
          ~seq:(9000 + at) ~ack:(fl.isn + 1) ~flags:(if short > 0 then 0x18 else 0x10) (String.init n (fun i -> stream (at + i))) in
      (match said, segments with
       | Blank, 1 | Validated, 1 -> Nv.send w.nv d
       | Nothing, 1 -> Nv.send ~flags:0 w.nv d
       | Blank, _ -> Nv.send ~flags:3 ~gso_size:mss w.nv (blank d)
       | Validated, _ -> Nv.send ~flags:1 ~gso_size:mss w.nv d
       | Nothing, _ -> Nv.send ~flags:0 ~gso_size:mss w.nv d);
      turn w;
      at + n) 0 runs

let client ~gso ~blank =
  match gso, blank with
  | true, true -> "Windows"
  | true, false -> "one that takes no blank checksums"
  | false, true -> "one that takes no aggregated frames"
  | false, false -> "one that takes neither"

(* what the client had of it: aggregated frames exactly if it takes them *)
let as_it_takes_them ~gso packets =
  let n = List.length (aggregated packets) in
  if gso && n <> List.length (List.filter (fun k -> k > 1) runs) then bad "%d aggregated frames" n;
  if (not gso) && n > 0 then bad "%d aggregated frames for a client that takes none" n

(* A world whose client B is the one that Windows' driver is played for; its
   netvm leaves at the end, for the next one's to arrive *)
let in_world ~gso ~blank ~client_gso case =
  let w = make_world ~gso:true ~blank:true ~b_gso:gso ~b_blank:blank ~client_gso () in
  case w;
  ignore (netvm_leaves w)

let downloads ~gso ~blank ~said (way, options, ip_options) =
  in_world ~gso ~blank ~client_gso:false (fun w ->
      let fl = to_server w ~sport:41000 ~from:(fun w -> w.b) in
      w.b.p.got <- [];
      let total = download w fl ~said ?ip_options ~options () in
      let packets = polled w.b in
      as_it_takes_them ~gso packets;
      all_arrives ~seq:9000 ~total packets);
  verdict "a download of %d frames, %s, aggregated ones %s, to %s" (List.length runs) way
    (match said with Blank -> "with a blank checksum" | Validated -> "validated" | Nothing -> "without a flag") (client ~gso ~blank)

(* The same from another client of the firewall's, a Linux one, whose frames
   it takes aggregated with --client-gso *)
let from_a_client ~gso ~blank =
  in_world ~gso ~blank ~client_gso:true (fun w ->
      let fl = flow w.a b_ip ~sport:42000 ~dport:445 in
      w.b.p.got <- [];
      List.iter (fun segments -> send w w.a [ aggregate ~gso:1448 fl (segments * 1448) ]) runs;
      let packets = polled w.b in
      as_it_takes_them ~gso packets;
      all_arrives ~seq:(fl.isn + 1) ~total:fl.off packets);
  verdict "%d frames of a Linux client's with --client-gso, to %s" (List.length runs) (client ~gso ~blank)

(* The driver as it is played here takes what a Linux netvm sends to it, and
   of the same frame without a flag nothing where it cuts it *)
let model () =
  let n = 10 * 1448 in
  let d = tcp_frame ~options:timestamps ~macs:(mac_b, mac_nvb) ~src:server ~dst:b_ip ~sport:443 ~dport:41000 ~seq:9000 ~ack:1
      ~flags:0x10 (String.init n stream) in
  let packet flags bytes = { W.bytes; flags; mss = 1448 } in
  all_arrives ~seq:9000 ~total:n [ packet 3 (blank d) ];
  all_arrives ~seq:9000 ~total:n [ packet 1 d ];
  List.iter (fun (name, (o : W.options)) ->
      let whole = o.large && not o.split in
      if List.exists W.accepted (W.process o ~mac:mac_b (packet 0 d)) <> whole then bad "%s: a frame without a flag" name) settings;
  verdict "the driver takes an aggregated frame that is flagged, and one that is not only where it leaves it whole"

let () =
  let each f = List.iter (fun gso -> List.iter (fun blank -> f ~gso ~blank) [ true; false ]) [ true; false ] in
  model ();
  each (fun ~gso ~blank ->
      List.iter (fun way -> List.iter (fun said -> downloads ~gso ~blank ~said way) [ Blank; Validated; Nothing ])
        [ ("on the fast path", timestamps, None); ("with two SACK blocks", timestamps ^ sack 2, None);
          ("with IP options", timestamps, Some "\001\001\001\001") ];
      from_a_client ~gso ~blank);
  Printf.printf "SUMMARY %d passed, %d failed\n" !passes !failures;
  exit (if !failures = 0 then 0 else 1)
