(* Segment.tcp: every segment fits, the payload comes through whole and in
   order, sequence numbers advance by it, PSH and FIN only on the last, the
   IPv4 id counts up, and each segment marshals. *)

let failures = ref 0
let check name ok =
  Printf.printf "%s %s\n%!" (if ok then "PASS" else "FAIL") name;
  if not ok then incr failures

let () =
  Random.init 3;
  let bad = ref 0 and cut = ref 0 in
  for _ = 1 to 20_000 do
    let plen = Random.int 65000 in
    let payload = Cstruct.of_string (String.init plen (fun _ -> Char.chr (Random.int 256))) in
    let options = match Random.int 3 with 0 -> [] | 1 -> [ Tcp.Options.Noop; Tcp.Options.Noop; Tcp.Options.Timestamp (1l, 2l) ] | _ -> [ Tcp.Options.Timestamp (5l, 6l) ] in
    let psh = Random.bool () and fin = Random.int 10 = 0 in
    let seq = Int32.of_int (Random.bits ()) in
    let tcp = { Tcp.Tcp_packet.urg = false; ack = true; psh; rst = false; syn = false; fin; window = 501; options;
                sequence = Tcp.Sequence.of_int32 seq; ack_number = Tcp.Sequence.of_int32 9l;
                src_port = 443; dst_port = 40000 } in
    let ip = { Ipv4_packet.src = Ipaddr.V4.of_string_exn "185.220.101.1"; dst = Ipaddr.V4.of_string_exn "10.137.0.20";
               id = Random.int 65536; off = 0x4000; ttl = 63; proto = 6; options = Cstruct.empty } in
    let p : Nat_packet.t = `IPv4 (ip, `TCP (tcp, payload)) in
    let max_len = 1500 in
    match Segment.tcp p ~max_len with
    | None -> if Nat_packet.length p > max_len then incr bad
    | Some segs ->
      incr cut;
      let n = List.length segs in
      let ok = ref (Nat_packet.length p > max_len) in
      let buf = Buffer.create plen in
      List.iteri (fun k s ->
          let (`IPv4 (ip', t)) = s in
          match t with
          | `TCP (tcp', pl) ->
            if Nat_packet.length s > max_len then ok := false;
            if Int32.compare (Tcp.Sequence.to_int32 tcp'.Tcp.Tcp_packet.sequence)
                (Int32.add seq (Int32.of_int (Buffer.length buf))) <> 0 then ok := false;
            if tcp'.psh <> (psh && k = n - 1) || tcp'.fin <> (fin && k = n - 1) then ok := false;
            if ip'.Ipv4_packet.id <> (ip.Ipv4_packet.id + k) land 0xffff then ok := false;
            Buffer.add_string buf (Cstruct.to_string pl);
            let out = Cstruct.create max_len in
            (match Nat_packet.into_cstruct s out with Ok (_, []) -> () | _ -> ok := false)
          | _ -> ok := false) segs;
      if not (!ok && Buffer.contents buf = Cstruct.to_string payload) then incr bad
  done;
  check (Printf.sprintf "segment: %d packets cut, %d wrong" !cut !bad) (!bad = 0 && !cut > 0);
  (* A link narrower than 576 bytes, IPv4's minimum datagram size, is not
     cut for: at an MTU the client chose to be tiny, one 64 KB packet would
     make thousands of segments. *)
  let big =
    let tcp = { Tcp.Tcp_packet.urg = false; ack = true; psh = true; rst = false; syn = false; fin = false;
                window = 501; options = []; sequence = Tcp.Sequence.of_int32 1l;
                ack_number = Tcp.Sequence.of_int32 9l; src_port = 443; dst_port = 40000 } in
    let ip = { Ipv4_packet.src = Ipaddr.V4.of_string_exn "185.220.101.1"; dst = Ipaddr.V4.of_string_exn "10.137.0.20";
               id = 1; off = 0x4000; ttl = 63; proto = 6; options = Cstruct.empty } in
    (`IPv4 (ip, `TCP (tcp, Cstruct.create 60000)) : Nat_packet.t) in
  let segments max_len = match Segment.tcp big ~max_len with None -> 0 | Some l -> List.length l in
  check (Printf.sprintf "segment: no cut below 576 bytes (%d segments at 575, %d at 48)" (segments 575) (segments 48))
    (segments 575 = 0 && segments 48 = 0);
  check (Printf.sprintf "segment: cut at 576 (%d segments)" (segments 576)) (segments 576 = 112);
  exit (if !failures = 0 then 0 else 1)
